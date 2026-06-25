//! `drmlibre remove` — orchestration around the engine: argument validation,
//! output-path resolution, atomic temp writes, and exit codes. Mirrors the
//! behavior of `DeDRM_plugin/standalone/remove_drm.py::run`.

use std::path::{Path, PathBuf};

use drmlibre_core::{decrypt, Config, Error, KeyInputs, KeyStore, Options, Outcome};

use crate::RemoveArgs;

/// Run the `remove` command. Returns a process exit code (0 ok, 1 on any error).
pub fn run(args: &RemoveArgs) -> i32 {
    let force = args.force || args.overwrite;
    let overwrite_original = args.overwrite;

    // --- argument validation (matches the Python CLI) ---
    if overwrite_original && (args.output.is_some() || args.outputdir.is_some()) {
        eprintln!("Can't use --overwrite together with --output or --outputdir.");
        return 1;
    }
    if args.output.is_some() && args.files.len() > 1 {
        eprintln!("Cannot set an output file name when there are multiple input files.");
        return 1;
    }
    if args.outputdir.is_some() && args.output.as_deref().is_some_and(Path::is_absolute) {
        eprintln!(
            "--output is an absolute path even though --outputdir is set.\n\
             Remove --outputdir, or pass a relative path to --output."
        );
        return 1;
    }

    let mut config = match Config::load(&args.common.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Warning: could not read config ({e}); continuing without it.");
            Config::default()
        }
    };

    let inputs = KeyInputs {
        serials: args.serial.clone(),
        pids: args.pid.clone(),
        passphrases: args.passphrase.clone(),
        key_files: args.key.clone(),
        android_backups: args.android_backup.clone(),
    };
    let mut keys = KeyStore::gather(&config, &inputs);
    let opts = Options::from(&config.options);

    let mut had_error = false;
    for file in &args.files {
        let file = match std::path::absolute(file) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Skipping {} - {e}.", file.display());
                had_error = true;
                continue;
            }
        };
        if !file.is_file() {
            eprintln!("Skipping file {} - not found.", file.display());
            had_error = true;
            continue;
        }

        let output = match resolve_output_path(
            &file,
            args.output.as_deref(),
            args.outputdir.as_deref(),
            overwrite_original,
        ) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Skipping file {} - {e}.", file.display());
                had_error = true;
                continue;
            }
        };

        if !overwrite_original && output.is_file() && !force {
            eprintln!(
                "Skipping file {} because the output file already exists (use --force).",
                file.display()
            );
            had_error = true;
            continue;
        }

        println!("Processing {}", file.display());
        match process_one(&file, &output, &mut keys, &opts) {
            Ok(()) => println!("Saved DRM-free file to {}", output.display()),
            Err(e) => {
                eprintln!("{e}");
                had_error = true;
            }
        }
    }

    // Persist any keys that were auto-extracted from a local install, so future
    // runs are fast and work offline.
    if keys.has_new_keys() && keys.merge_into_config(&mut config) {
        match config.save(&args.common.config) {
            Ok(()) => println!(
                "Saved newly found key(s) to {}",
                args.common.config.display()
            ),
            Err(e) => eprintln!("Warning: could not save keys to config: {e}"),
        }
    }

    i32::from(had_error)
}

/// Decrypt a single file atomically: the engine writes to a temp file that is
/// only renamed into place on success.
fn process_one(
    input: &Path,
    output: &Path,
    keys: &mut KeyStore,
    opts: &Options,
) -> Result<(), Error> {
    ensure_parent_dir(output)?;
    let tmp = temp_sibling(output);
    let _ = std::fs::remove_file(&tmp);

    // Contain any panic in the engine so one malformed file can't abort a whole
    // multi-file run; turn it into a per-file error instead.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decrypt(input, &tmp, keys, opts)
    }))
    .unwrap_or_else(|_| {
        Err(Error::Decrypt(
            "internal error while processing this file (skipped)".into(),
        ))
    });

    match result {
        Ok(Outcome::Decrypted) => {
            std::fs::rename(&tmp, output)?;
            Ok(())
        }
        Ok(Outcome::AlreadyDrmFree) => {
            let _ = std::fs::remove_file(&tmp);
            // The file had no DRM; copy the original through unchanged.
            if input != output {
                std::fs::copy(input, output)?;
            }
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Resolve the output path, mirroring `_resolve_output_path`. `file` is assumed
/// absolute.
fn resolve_output_path(
    file: &Path,
    output: Option<&Path>,
    outputdir: Option<&Path>,
    overwrite_original: bool,
) -> std::io::Result<PathBuf> {
    if overwrite_original {
        return Ok(file.to_path_buf());
    }
    if let Some(output) = output {
        if let Some(dir) = outputdir {
            if !output.is_absolute() {
                return std::path::absolute(dir.join(output));
            }
        }
        return std::path::absolute(output);
    }

    let file_name = file.file_name().unwrap_or_default();
    let base = match outputdir {
        Some(dir) => dir.to_path_buf(),
        None => std::env::current_dir()?,
    };
    let out = std::path::absolute(base.join(file_name))?;
    if out == file {
        // Writing next to the source: add a suffix so we don't clobber it.
        return Ok(with_nodrm_suffix(&out));
    }
    Ok(out)
}

fn with_nodrm_suffix(path: &Path) -> PathBuf {
    let stem = path
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let mut name = format!("{stem}_nodrm");
    if let Some(ext) = path.extension() {
        name.push('.');
        name.push_str(&ext.to_string_lossy());
    }
    path.with_file_name(name)
}

fn temp_sibling(output: &Path) -> PathBuf {
    let mut name = output.file_name().unwrap_or_default().to_os_string();
    name.push(".drmlibre-tmp");
    output.with_file_name(name)
}

fn ensure_parent_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}
