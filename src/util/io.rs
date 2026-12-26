use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;
use walkdir::WalkDir;

pub fn get_file_extension(path: &Path) -> &str {
    match path.file_name().and_then(|n| n.to_str()) {
        Some(name) => match name.rfind('.') {
            Some(pos) => &name[pos + 1..],
            None => "",
        },
        None => "",
    }
}

pub fn get_file_extension_str(path: &str, sep: char) -> &str {
    let last_sep = path.rfind(sep).map(|i| i as isize).unwrap_or(-1);
    match path.rfind('.') {
        Some(last_dot) if (last_dot as isize) > last_sep => &path[last_dot + 1..],
        _ => "",
    }
}

pub fn get_name_without_extension(path: &Path) -> &str {
    match path.file_name().and_then(|n| n.to_str()) {
        Some(name) => match name.rfind('.') {
            Some(pos) => &name[..pos],
            None => name,
        },
        None => "",
    }
}

pub fn create_parent_directories(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

pub fn delete_directory(path: &Path) -> io::Result<()> {
    if !path.exists() && path.symlink_metadata().is_err() {
        return Ok(());
    }
    if !path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("Not a directory: {}", path.display()),
        ));
    }
    fs::remove_dir_all(path)
}

pub fn copy_directory(src: &Path, dest: &Path) -> io::Result<()> {
    let real_src = fs::canonicalize(src)?;
    if !real_src.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("Not a directory: {}", src.display()),
        ));
    }
    let canon_dest = to_canonical_path(dest)?;
    if canon_dest.starts_with(&real_src) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Destination is the source directory or inside it: {}",
                dest.display()
            ),
        ));
    }
    for entry in WalkDir::new(&real_src) {
        let entry = entry.map_err(io::Error::other)?;
        let rel = entry.path().strip_prefix(&real_src).unwrap();
        let target = canon_dest.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(p) = target.parent() {
                fs::create_dir_all(p)?;
            }
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

pub fn to_canonical_path(path: &Path) -> io::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut existing = abs.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while existing.symlink_metadata().is_err() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
            match existing.parent() {
                Some(p) => existing = p,
                None => return Ok(lexical_normalize(&abs)),
            }
        } else {
            return Ok(lexical_normalize(&abs));
        }
    }
    let mut real = fs::canonicalize(existing)?;
    for part in tail.into_iter().rev() {
        real.push(part);
    }
    Ok(lexical_normalize(&real))
}

pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

pub fn is_non_empty_directory(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    match fs::read_dir(path) {
        Ok(mut rd) => rd.next().is_some(),
        Err(_) => true,
    }
}

pub fn resolve_directory_name(path: &Path) -> io::Result<String> {
    if !path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("No such file: {}", path.display()),
        ));
    }
    if !path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("Not a directory: {}", path.display()),
        ));
    }
    let abs = if path.is_absolute() {
        lexical_normalize(path)
    } else {
        lexical_normalize(&std::env::current_dir()?.join(path))
    };
    Ok(abs
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| abs.to_string_lossy().into_owned()))
}

pub fn recursive_modified_time_ms(path: &Path) -> io::Result<u128> {
    let mut max_ms: u128 = 0;
    for entry in WalkDir::new(path).follow_links(false) {
        let entry = entry.map_err(io::Error::other)?;
        if let Ok(meta) = entry.metadata() {
            if let Ok(mtime) = meta.modified() {
                if let Ok(dur) = mtime.duration_since(UNIX_EPOCH) {
                    let ms = dur.as_millis();
                    if ms > max_ms {
                        max_ms = ms;
                    }
                }
            }
        }
    }
    Ok(max_ms)
}

pub fn sanitize_path(base: &Path, path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Err("Path is empty.".to_string());
    }
    let original = Path::new(path);
    if original.is_absolute() {
        return Err(format!("Absolute paths are not allowed: {path}"));
    }
    let abs_base = if base.is_absolute() {
        lexical_normalize(base)
    } else {
        lexical_normalize(&std::env::current_dir().unwrap_or_default().join(base))
    };
    let resolved = lexical_normalize(&abs_base.join(original));
    if !resolved.starts_with(&abs_base) {
        return Err(format!("Path traverses outside the base directory: {path}"));
    }
    let rel = resolved
        .strip_prefix(&abs_base)
        .map_err(|e| e.to_string())?;
    Ok(rel.to_string_lossy().into_owned())
}
