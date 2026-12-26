use std::path::{Path, PathBuf};
use std::process;

use apkrs::config::{Config, DecodeAssets, DecodeResolve, DecodeResources, DecodeSources};
use apkrs::error::ApktoolError;
use apkrs::log::{LogLevel, set_level};
use apkrs::res::aapt::AaptManager;
use apkrs::util::io::{get_file_extension, get_name_without_extension};
use apkrs::{ApkBuilder, ApkDecoder, BAKSMALI_VERSION, Framework, SMALI_VERSION, VERSION};

#[derive(Clone, Copy, PartialEq, Eq)]
enum CmdKind {
    All,
    Decode,
    Build,
    InstallFramework,
    CleanFrameworks,
    ListFrameworks,
    PublicizeResources,
}

fn main() {
    #[cfg(not(target_pointer_width = "64"))]
    eprintln!("Warning: Apktool no longer supports 32-bit platforms.");

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage(CmdKind::All, false);
        return;
    }

    let cmd = args[0].as_str();
    let cmd_args = &args[1..];

    let result = match cmd {
        "d" | "decode" => cmd_decode(cmd_args),
        "b" | "build" => cmd_build(cmd_args),
        "if" | "install-framework" => cmd_install_framework(cmd_args),
        "cf" | "clean-frameworks" => cmd_clean_frameworks(cmd_args),
        "lf" | "list-frameworks" => cmd_list_frameworks(cmd_args),
        "pr" | "publicize-resources" => cmd_publicize_resources(cmd_args),
        "h" | "help" | "-help" | "--help" | "-h" => {
            print_usage(CmdKind::All, true);
            Ok(())
        }
        "v" | "version" | "-version" | "--version" | "-V" => {
            println!("{VERSION}");
            Ok(())
        }
        other => {
            eprintln!("Unrecognized command: {other}");
            print_usage(CmdKind::All, false);
            process::exit(1);
        }
    };

    if let Err(err) = result {
        eprintln!("{err}");
        process::exit(1);
    }
}

fn cmd_decode(args: &[String]) -> apkrs::Result<()> {
    let mut config = Config::new(VERSION);
    let mut positional: Vec<String> = Vec::new();
    let mut out_dir_opt: Option<PathBuf> = None;

    let mut verbose = false;
    let mut quiet = false;
    let mut all_src = false;
    let mut no_src = false;
    let mut no_debug_info = false;
    let mut no_res = false;
    let mut only_manifest = false;
    let mut res_resolve_mode: Option<String> = None;
    let mut keep_broken_res = false;
    let mut ignore_raw_values = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_usage(CmdKind::Decode, true);
                return Ok(());
            }
            "-v" | "--verbose" => verbose = true,
            "-q" | "--quiet" => quiet = true,
            "-f" | "--force" => config.forced = true,
            "-a" | "--all-src" => all_src = true,
            "-s" | "--no-src" => no_src = true,
            "--no-debug-info" => no_debug_info = true,
            "-r" | "--no-res" => no_res = true,
            "--only-manifest" => only_manifest = true,
            "--keep-broken-res" => keep_broken_res = true,
            "--ignore-raw-values" => ignore_raw_values = true,
            "--match-original" => config.analysis_mode = true,
            "--no-assets" => config.decode_assets = DecodeAssets::None,
            "-j" | "--jobs" => {
                let v = next_opt_val(args, &mut i, arg, CmdKind::Decode);
                let n: usize = v.parse().unwrap_or_else(|_| {
                    eprintln!("Invalid value for {arg}: {v}");
                    process::exit(1);
                });
                config.jobs = n;
            }
            "-p" | "--frame-path" => {
                let v = next_opt_val(args, &mut i, arg, CmdKind::Decode);
                config.framework_directory = Some(v);
            }
            "-t" | "--frame-tag" => {
                let v = next_opt_val(args, &mut i, arg, CmdKind::Decode);
                config.framework_tag = Some(v);
            }
            "-l" | "--lib" => {
                let v = next_opt_val(args, &mut i, arg, CmdKind::Decode);
                if let Some((pkg, files)) = v.split_once(':') {
                    let list: Vec<String> = files.split(',').map(|s| s.to_string()).collect();
                    config.library_files.insert(pkg.to_string(), list);
                }
            }
            "--res-resolve-mode" => {
                res_resolve_mode = Some(next_opt_val(args, &mut i, arg, CmdKind::Decode));
            }
            "-o" | "--output" => {
                out_dir_opt = Some(PathBuf::from(next_opt_val(
                    args,
                    &mut i,
                    arg,
                    CmdKind::Decode,
                )));
            }
            "--" => {
                positional.extend_from_slice(&args[i + 1..]);
                break;
            }
            s if s.starts_with('-') && s.len() > 1 => {
                // Support combined short flags like `-rf`, `-sf`, `-fo`? Handle gracefully
                if !s.starts_with("--")
                    && s.len() > 2
                    && expand_decode_short_flags(
                        &s[1..],
                        &mut verbose,
                        &mut quiet,
                        &mut config.forced,
                        &mut all_src,
                        &mut no_src,
                        &mut no_res,
                    )
                {
                    // expanded
                } else {
                    eprintln!("Unrecognized option: {s}");
                    print_usage(CmdKind::Decode, true);
                    process::exit(1);
                }
            }
            _ => positional.push(arg.to_string()),
        }
        i += 1;
    }

    setup_verbosity(&mut config, verbose, quiet);

    let apk_file = match positional.len() {
        0 => {
            eprintln!("Input apk file was not specified.");
            process::exit(1);
        }
        1 => PathBuf::from(&positional[0]),
        _ => {
            eprintln!("Invalid arguments.");
            print_usage(CmdKind::Decode, true);
            process::exit(1);
        }
    };

    if all_src {
        config.decode_sources = DecodeSources::Full;
    }
    if no_src {
        if all_src {
            print_conflict("-s/--no-src", "-a/--all-src");
        } else {
            config.decode_sources = DecodeSources::None;
        }
    }
    if no_debug_info {
        if no_src {
            print_conflict("--no-debug-info", "-s/--no-src");
        } else {
            config.baksmali_debug_mode = false;
        }
    }
    if no_res {
        config.decode_resources = DecodeResources::None;
    }
    if only_manifest {
        if no_res {
            print_conflict("--only-manifest", "-r/--no-res");
        } else {
            config.decode_resources = DecodeResources::OnlyManifest;
        }
    }
    if let Some(mode) = res_resolve_mode {
        if no_res {
            print_conflict("--res-resolve-mode", "-r/--no-res");
        } else if only_manifest {
            print_conflict("--res-resolve-mode", "--only-manifest");
        } else {
            match mode.as_str() {
                "default" => config.decode_resolve = DecodeResolve::Default,
                "greedy" => config.decode_resolve = DecodeResolve::Greedy,
                "lazy" => config.decode_resolve = DecodeResolve::Lazy,
                _ => {
                    eprintln!("Unknown resolve resources mode: {mode}");
                    eprintln!("Expect: 'default', 'greedy' or 'lazy'.");
                    process::exit(1);
                }
            }
        }
    }
    if keep_broken_res {
        if no_res {
            print_conflict("--keep-broken-res", "-r/--no-res");
        } else if only_manifest {
            print_conflict("--keep-broken-res", "--only-manifest");
        } else {
            config.keep_broken_resources = true;
        }
    }
    if ignore_raw_values {
        if no_res {
            print_conflict("--ignore-raw-values", "-r/--no-res");
        } else {
            config.ignore_raw_values = true;
        }
    }

    let out_dir = match out_dir_opt {
        Some(p) => p,
        None => {
            let out_name = if get_file_extension(&apk_file) == "apk" {
                get_name_without_extension(&apk_file).trim().to_string()
            } else {
                format!(
                    "{}.out",
                    apk_file
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default()
                )
            };
            apk_file
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.join(&out_name))
                .unwrap_or_else(|| PathBuf::from(out_name))
        }
    };

    ApkDecoder::new(&apk_file, config)?.decode(&out_dir)
}

fn expand_decode_short_flags(
    chars: &str,
    verbose: &mut bool,
    quiet: &mut bool,
    forced: &mut bool,
    all_src: &mut bool,
    no_src: &mut bool,
    no_res: &mut bool,
) -> bool {
    if !chars
        .chars()
        .all(|c| matches!(c, 'v' | 'q' | 'f' | 'a' | 's' | 'r'))
    {
        return false;
    }
    for c in chars.chars() {
        match c {
            'v' => *verbose = true,
            'q' => *quiet = true,
            'f' => *forced = true,
            'a' => *all_src = true,
            's' => *no_src = true,
            'r' => *no_res = true,
            _ => unreachable!(),
        }
    }
    true
}

fn cmd_build(args: &[String]) -> apkrs::Result<()> {
    let mut config = Config::new(VERSION);
    let mut positional: Vec<String> = Vec::new();
    let mut out_file_opt: Option<PathBuf> = None;

    let mut verbose = false;
    let mut quiet = false;
    let mut no_apk = false;
    let mut copy_original = false;
    let mut debuggable = false;
    let mut net_sec_conf = false;
    let mut aapt_opt: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_usage(CmdKind::Build, true);
                return Ok(());
            }
            "-v" | "--verbose" => verbose = true,
            "-q" | "--quiet" => quiet = true,
            "-f" | "--force" => config.forced = true,
            "--no-apk" => no_apk = true,
            "--no-crunch" => config.no_crunch = true,
            "--copy-original" => copy_original = true,
            "--debuggable" => debuggable = true,
            "--net-sec-conf" => net_sec_conf = true,
            "-j" | "--jobs" => {
                let v = next_opt_val(args, &mut i, arg, CmdKind::Build);
                config.jobs = v.parse().unwrap_or_else(|_| {
                    eprintln!("Invalid value for {arg}: {v}");
                    process::exit(1);
                });
            }
            "-p" | "--frame-path" => {
                config.framework_directory = Some(next_opt_val(args, &mut i, arg, CmdKind::Build));
            }
            "-l" | "--lib" => {
                let v = next_opt_val(args, &mut i, arg, CmdKind::Build);
                if let Some((pkg, files)) = v.split_once(':') {
                    let list: Vec<String> = files.split(',').map(|s| s.to_string()).collect();
                    config.library_files.insert(pkg.to_string(), list);
                }
            }
            "--aapt" => {
                aapt_opt = Some(next_opt_val(args, &mut i, arg, CmdKind::Build));
            }
            "-o" | "--output" => {
                out_file_opt = Some(PathBuf::from(next_opt_val(
                    args,
                    &mut i,
                    arg,
                    CmdKind::Build,
                )));
            }
            "--" => {
                positional.extend_from_slice(&args[i + 1..]);
                break;
            }
            s if s.starts_with('-') && s.len() > 1 => {
                eprintln!("Unrecognized option: {s}");
                print_usage(CmdKind::Build, true);
                process::exit(1);
            }
            _ => positional.push(arg.to_string()),
        }
        i += 1;
    }

    setup_verbosity(&mut config, verbose, quiet);

    let apk_dir = match positional.len() {
        0 => PathBuf::from("."),
        1 => PathBuf::from(&positional[0]),
        _ => {
            eprintln!("Invalid arguments.");
            print_usage(CmdKind::Build, true);
            process::exit(1);
        }
    };

    config.no_apk = no_apk;
    config.copy_original = copy_original;
    if debuggable {
        if copy_original {
            print_conflict("--debuggable", "--copy-original");
        } else {
            config.debuggable = true;
        }
    }
    if net_sec_conf {
        if copy_original {
            print_conflict("--net-sec-conf", "--copy-original");
        } else {
            config.net_sec_conf = true;
        }
    }
    if let Some(aapt_bin) = aapt_opt {
        if AaptManager::get_binary_version(Path::new(&aapt_bin))? == 1 {
            return Err(ApktoolError::msg("Legacy aapt is no longer supported."));
        }
        config.aapt_binary = Some(aapt_bin);
    }

    let out_file = if out_file_opt.is_some() && no_apk {
        print_conflict("-o/--output", "--no-apk");
        None
    } else {
        out_file_opt
    };

    ApkBuilder::new(&apk_dir, config)?.build(out_file.as_deref())
}

fn cmd_install_framework(args: &[String]) -> apkrs::Result<()> {
    let mut config = Config::new(VERSION);
    let mut positional: Vec<String> = Vec::new();
    let mut verbose = false;
    let mut quiet = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_usage(CmdKind::InstallFramework, true);
                return Ok(());
            }
            "-v" | "--verbose" => verbose = true,
            "-q" | "--quiet" => quiet = true,
            "-p" | "--frame-path" => {
                config.framework_directory =
                    Some(next_opt_val(args, &mut i, arg, CmdKind::InstallFramework));
            }
            "-t" | "--frame-tag" => {
                config.framework_tag =
                    Some(next_opt_val(args, &mut i, arg, CmdKind::InstallFramework));
            }
            s if s.starts_with('-') && s.len() > 1 => {
                eprintln!("Unrecognized option: {s}");
                print_usage(CmdKind::InstallFramework, true);
                process::exit(1);
            }
            _ => positional.push(arg.to_string()),
        }
        i += 1;
    }

    setup_verbosity(&mut config, verbose, quiet);

    let apk_file = match positional.len() {
        0 => {
            eprintln!("Input apk file was not specified.");
            process::exit(1);
        }
        1 => PathBuf::from(&positional[0]),
        _ => {
            eprintln!("Invalid arguments.");
            print_usage(CmdKind::InstallFramework, true);
            process::exit(1);
        }
    };

    Framework::new(config).install(&apk_file)?;
    Ok(())
}

fn cmd_clean_frameworks(args: &[String]) -> apkrs::Result<()> {
    let config = parse_frame_list_clean_args(args, CmdKind::CleanFrameworks);
    Framework::new(config).clean_directory()
}

fn cmd_list_frameworks(args: &[String]) -> apkrs::Result<()> {
    let config = parse_frame_list_clean_args(args, CmdKind::ListFrameworks);
    for file in Framework::new(config).list_directory()? {
        if let Some(name) = file.file_name() {
            println!("{}", name.to_string_lossy());
        }
    }
    Ok(())
}

fn parse_frame_list_clean_args(args: &[String], kind: CmdKind) -> Config {
    let mut config = Config::new(VERSION);
    let mut verbose = false;
    let mut quiet = false;
    let mut force_all = false;
    let mut has_tag = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_usage(kind, true);
                process::exit(0);
            }
            "-v" | "--verbose" => verbose = true,
            "-q" | "--quiet" => quiet = true,
            "-a" | "--all" => force_all = true,
            "-p" | "--frame-path" => {
                config.framework_directory = Some(next_opt_val(args, &mut i, arg, kind));
            }
            "-t" | "--frame-tag" => {
                config.framework_tag = Some(next_opt_val(args, &mut i, arg, kind));
                has_tag = true;
            }
            s if s.starts_with('-') && s.len() > 1 => {
                eprintln!("Unrecognized option: {s}");
                print_usage(kind, true);
                process::exit(1);
            }
            _ => positional.push(arg.to_string()),
        }
        i += 1;
    }

    setup_verbosity(&mut config, verbose, quiet);

    if !positional.is_empty() {
        eprintln!("Invalid arguments.");
        print_usage(kind, true);
        process::exit(1);
    }
    if force_all {
        if has_tag {
            print_conflict("-a/--all", "-t/--frame-tag");
        } else {
            config.forced = true;
        }
    }
    config
}

fn cmd_publicize_resources(args: &[String]) -> apkrs::Result<()> {
    let mut config = Config::new(VERSION);
    let mut verbose = false;
    let mut quiet = false;
    let mut positional: Vec<String> = Vec::new();

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage(CmdKind::PublicizeResources, true);
                return Ok(());
            }
            "-v" | "--verbose" => verbose = true,
            "-q" | "--quiet" => quiet = true,
            s if s.starts_with('-') && s.len() > 1 => {
                eprintln!("Unrecognized option: {s}");
                print_usage(CmdKind::PublicizeResources, true);
                process::exit(1);
            }
            _ => positional.push(arg.clone()),
        }
    }
    setup_verbosity(&mut config, verbose, quiet);

    let arsc_file = match positional.len() {
        0 => {
            eprintln!("Input arsc file was not specified.");
            process::exit(1);
        }
        1 => PathBuf::from(&positional[0]),
        _ => {
            eprintln!("Invalid arguments.");
            print_usage(CmdKind::PublicizeResources, true);
            process::exit(1);
        }
    };
    Framework::new(config).publicize_resources(&arsc_file)
}

fn next_opt_val(args: &[String], i: &mut usize, opt: &str, kind: CmdKind) -> String {
    *i += 1;
    if *i >= args.len() {
        eprintln!("Missing argument for option: {opt}");
        print_usage(kind, true);
        process::exit(1);
    }
    args[*i].clone()
}

fn setup_verbosity(config: &mut Config, verbose: bool, quiet: bool) {
    let mut level = LogLevel::Info;
    if verbose {
        config.verbose = true;
        level = LogLevel::Debug;
    }
    if quiet {
        if verbose {
            print_conflict("-q/--quiet", "-v/--verbose");
        } else {
            level = LogLevel::Off;
        }
    }
    set_level(level);
}

fn print_conflict(opt: &str, conflict: &str) {
    eprintln!("Ignoring {opt} (cannot be used with {conflict})");
}

fn print_usage(kind: CmdKind, advanced: bool) {
    println!("Apktool {VERSION} (apkrs - Rust) - a tool for reengineering Android apk files");
    println!("with smali {SMALI_VERSION} and baksmali {BAKSMALI_VERSION}");
    if advanced {
        println!("Apache License 2.0 (https://www.apache.org/licenses/LICENSE-2.0)");
    }
    println!();
    println!("General options:");
    println!(" -q,--quiet                  Suppress normal output.");
    println!(" -v,--verbose                Increase output verbosity.");
    println!();

    if kind == CmdKind::All || kind == CmdKind::Decode {
        println!("apkrs d|decode [options] <apk-file>");
        println!(
            " -a,--all-src                Decode all sources in the apk (includes unknown dex files)."
        );
        println!(" -f,--force                  Force delete destination directory.");
        println!(
            " -j,--jobs <num>             Set the number of jobs to execute in parallel to <num>."
        );
        println!(" -l,--lib <package:file>     Use shared library <package> located in <file>.");
        println!(" -o,--output <dir>           Output decoded files to <dir>. (default: apk.out)");
        println!(" -p,--frame-path <dir>       Use framework files located in <dir>.");
        println!(" -r,--no-res                 Do not decode resources.");
        println!(" -s,--no-src                 Do not decode sources.");
        println!(" -t,--frame-tag <tag>        Use framework files tagged with <tag>.");
        if advanced {
            println!(
                "    --ignore-raw-values      Ignore raw attribute values in XML resource files."
            );
            println!(
                "    --keep-broken-res        Decode resources even when invalid configs are detected."
            );
            println!(
                "    --match-original         Keep files closest to original as possible (prevents rebuild)."
            );
            println!("    --no-assets              Do not decode assets.");
            println!(
                "    --no-debug-info          Do not include debug info in sources (.local, .param, .line, etc.)"
            );
            println!(
                "    --only-manifest          Only decode AndroidManifest.xml without resources."
            );
            println!(
                "    --res-resolve-mode <m>   Set resolve mode: 'default', 'greedy' or 'lazy'."
            );
        }
        println!();
    }

    if kind == CmdKind::All || kind == CmdKind::Build {
        println!("apkrs b|build [options] <apk-dir>");
        println!(" -f,--force                  Skip changes detection and build all files.");
        println!(
            " -j,--jobs <num>             Set the number of jobs to execute in parallel to <num>."
        );
        println!(" -l,--lib <package:file>     Use shared library <package> located in <file>.");
        println!(
            " -o,--output <file>          Output the built apk to <file>. (default: dist/name.apk)"
        );
        println!(" -p,--frame-path <dir>       Use framework files located in <dir>.");
        if advanced {
            println!("    --aapt <file>            Use aapt2 binary located in <file>.");
            println!(
                "    --copy-original          Copy original AndroidManifest.xml and META-INF."
            );
            println!(
                "    --debuggable             Set android:debuggable to \"true\" in AndroidManifest.xml."
            );
            println!(
                "    --net-sec-conf           Add a generic network security configuration file."
            );
            println!(
                "    --no-apk                 Disable repacking of the built files into a new apk."
            );
            println!(
                "    --no-crunch              Disable crunching of resource files during the build step."
            );
        }
        println!();
    }

    if kind == CmdKind::All || kind == CmdKind::InstallFramework {
        println!("apkrs if|install-framework [options] <apk-file>");
        println!(" -p,--frame-path <dir>       Set the path for framework files to <dir>.");
        println!(" -t,--frame-tag <tag>        Suffix framework files with <tag>.");
        println!();
    }

    if (advanced && kind == CmdKind::All) || kind == CmdKind::CleanFrameworks {
        println!("apkrs cf|clean-frameworks [options]");
        println!(" -a,--all                    Include all framework files regardless of tag.");
        println!(" -p,--frame-path <dir>       Set the path for framework files to <dir>.");
        println!(" -t,--frame-tag <tag>        Suffix framework files with <tag>.");
        println!();
    }

    if (advanced && kind == CmdKind::All) || kind == CmdKind::ListFrameworks {
        println!("apkrs lf|list-frameworks [options]");
        println!(" -a,--all                    Include all framework files regardless of tag.");
        println!(" -p,--frame-path <dir>       Set the path for framework files to <dir>.");
        println!(" -t,--frame-tag <tag>        Suffix framework files with <tag>.");
        println!();
    }

    if (advanced && kind == CmdKind::All) || kind == CmdKind::PublicizeResources {
        println!("apkrs pr|publicize-resources <arsc-file>");
        println!();
    }

    if kind == CmdKind::All {
        println!("apkrs h|help");
        println!();
        println!("apkrs v|version");
        println!();
    }
}
