use std::path::{Path, PathBuf};
use std::process;

use clap::error::ErrorKind;
use clap::{Args, CommandFactory, Parser, Subcommand};

use apkrs::config::{Config, DecodeAssets, DecodeResolve, DecodeResources, DecodeSources};
use apkrs::error::ApktoolError;
use apkrs::log::{LogLevel, set_level};
use apkrs::res::aapt::AaptManager;
use apkrs::util::io::{get_file_extension, get_name_without_extension};
use apkrs::{ApkBuilder, ApkDecoder, BAKSMALI_VERSION, Framework, SMALI_VERSION, VERSION};

fn banner() -> String {
    format!(
        "Apktool {VERSION} (apkrs - Rust) - a tool for reengineering Android apk files\n\
         with smali {SMALI_VERSION} and baksmali {BAKSMALI_VERSION}"
    )
}

#[derive(Parser)]
#[command(
    name = "apkrs",
    before_help = banner(),
    disable_version_flag = true,
    disable_help_subcommand = true
)]
struct Cli {
    /// Print version and exit.
    #[arg(short = 'V', long = "version")]
    version: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Args, Default)]
struct VerbosityArgs {
    /// Suppress normal output.
    #[arg(short = 'q', long = "quiet")]
    quiet: bool,

    /// Increase output verbosity.
    #[arg(short = 'v', long = "verbose")]
    verbose: bool,
}

#[derive(Args)]
struct FrameListCleanArgs {
    #[command(flatten)]
    verbosity: VerbosityArgs,

    /// Include all framework files regardless of tag.
    #[arg(short = 'a', long = "all")]
    all: bool,

    /// Set the path for framework files to <dir>.
    #[arg(short = 'p', long = "frame-path", value_name = "dir")]
    frame_path: Option<String>,

    /// Suffix framework files with <tag>.
    #[arg(short = 't', long = "frame-tag", value_name = "tag")]
    frame_tag: Option<String>,
}

#[derive(Args)]
struct DecodeArgs {
    #[command(flatten)]
    verbosity: VerbosityArgs,

    /// Decode all sources in the apk (includes unknown dex files).
    #[arg(short = 'a', long = "all-src")]
    all_src: bool,

    /// Force delete destination directory.
    #[arg(short = 'f', long = "force")]
    force: bool,

    /// Set the number of jobs to execute in parallel to <num>.
    #[arg(short = 'j', long = "jobs", value_name = "num")]
    jobs: Option<usize>,

    /// Use shared library <package> located in <file>.
    #[arg(short = 'l', long = "lib", value_name = "package:file")]
    lib: Vec<String>,

    /// Output decoded files to <dir>. (default: apk.out)
    #[arg(short = 'o', long = "output", value_name = "dir")]
    output: Option<PathBuf>,

    /// Use framework files located in <dir>.
    #[arg(short = 'p', long = "frame-path", value_name = "dir")]
    frame_path: Option<String>,

    /// Do not decode resources.
    #[arg(short = 'r', long = "no-res")]
    no_res: bool,

    /// Do not decode sources.
    #[arg(short = 's', long = "no-src")]
    no_src: bool,

    /// Use framework files tagged with <tag>.
    #[arg(short = 't', long = "frame-tag", value_name = "tag")]
    frame_tag: Option<String>,

    /// Ignore raw attribute values in XML resource files.
    #[arg(long = "ignore-raw-values")]
    ignore_raw_values: bool,

    /// Decode resources even when invalid configs are detected.
    #[arg(long = "keep-broken-res")]
    keep_broken_res: bool,

    /// Keep files closest to original as possible (prevents rebuild).
    #[arg(long = "match-original")]
    match_original: bool,

    /// Do not decode assets.
    #[arg(long = "no-assets")]
    no_assets: bool,

    /// Do not include debug info in sources (.local, .param, .line, etc.).
    #[arg(long = "no-debug-info")]
    no_debug_info: bool,

    /// Only decode AndroidManifest.xml without resources.
    #[arg(long = "only-manifest")]
    only_manifest: bool,

    /// Set resolve mode: 'default', 'greedy' or 'lazy'.
    #[arg(long = "res-resolve-mode", value_name = "mode")]
    res_resolve_mode: Option<String>,

    /// Input apk file.
    #[arg(value_name = "apk-file")]
    apk_file: Option<PathBuf>,
}

#[derive(Args)]
struct BuildArgs {
    #[command(flatten)]
    verbosity: VerbosityArgs,

    /// Skip changes detection and build all files.
    #[arg(short = 'f', long = "force")]
    force: bool,

    /// Set the number of jobs to execute in parallel to <num>.
    #[arg(short = 'j', long = "jobs", value_name = "num")]
    jobs: Option<usize>,

    /// Use shared library <package> located in <file>.
    #[arg(short = 'l', long = "lib", value_name = "package:file")]
    lib: Vec<String>,

    /// Output the built apk to <file>. (default: dist/name.apk)
    #[arg(short = 'o', long = "output", value_name = "file")]
    output: Option<PathBuf>,

    /// Use framework files located in <dir>.
    #[arg(short = 'p', long = "frame-path", value_name = "dir")]
    frame_path: Option<String>,

    /// Use aapt2 binary located in <file>.
    #[arg(long = "aapt", value_name = "file")]
    aapt: Option<String>,

    /// Copy original AndroidManifest.xml and META-INF.
    #[arg(long = "copy-original")]
    copy_original: bool,

    /// Set android:debuggable to "true" in AndroidManifest.xml.
    #[arg(long = "debuggable")]
    debuggable: bool,

    /// Add a generic network security configuration file.
    #[arg(long = "net-sec-conf")]
    net_sec_conf: bool,

    /// Disable repacking of the built files into a new apk.
    #[arg(long = "no-apk")]
    no_apk: bool,

    /// Disable crunching of resource files during the build step.
    #[arg(long = "no-crunch")]
    no_crunch: bool,

    /// Input decoded project directory.
    #[arg(value_name = "apk-dir", default_value = ".")]
    apk_dir: PathBuf,
}

#[derive(Args)]
struct InstallFrameworkArgs {
    #[command(flatten)]
    verbosity: VerbosityArgs,

    /// Set the path for framework files to <dir>.
    #[arg(short = 'p', long = "frame-path", value_name = "dir")]
    frame_path: Option<String>,

    /// Suffix framework files with <tag>.
    #[arg(short = 't', long = "frame-tag", value_name = "tag")]
    frame_tag: Option<String>,

    /// Input framework apk file.
    #[arg(value_name = "apk-file")]
    apk_file: Option<PathBuf>,
}

#[derive(Args)]
struct PublicizeResourcesArgs {
    #[command(flatten)]
    verbosity: VerbosityArgs,

    /// Input resources.arsc file.
    #[arg(value_name = "arsc-file")]
    arsc_file: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Decode an APK or JAR into Smali sources, XML resources, and apktool.yml.
    #[command(name = "d", visible_alias = "decode", before_help = banner())]
    Decode(DecodeArgs),

    /// Rebuild a decoded project directory back into an APK.
    #[command(name = "b", visible_alias = "build", before_help = banner())]
    Build(BuildArgs),

    /// Install an Android framework APK into the framework cache.
    #[command(
        name = "if",
        visible_alias = "install-framework",
        before_help = banner()
    )]
    InstallFramework(InstallFrameworkArgs),

    /// Remove installed framework APKs.
    #[command(
        name = "cf",
        visible_alias = "clean-frameworks",
        before_help = banner()
    )]
    CleanFrameworks(FrameListCleanArgs),

    /// List installed framework APKs.
    #[command(
        name = "lf",
        visible_alias = "list-frameworks",
        before_help = banner()
    )]
    ListFrameworks(FrameListCleanArgs),

    /// Mark all resource entries in a resources.arsc file as public.
    #[command(
        name = "pr",
        visible_alias = "publicize-resources",
        before_help = banner()
    )]
    PublicizeResources(PublicizeResourcesArgs),

    /// Print help information.
    #[command(name = "h", visible_alias = "help")]
    Help,

    /// Print version information.
    #[command(name = "v", visible_alias = "version")]
    Version,
}

fn main() {
    #[cfg(not(target_pointer_width = "64"))]
    eprintln!("Warning: Apktool no longer supports 32-bit platforms.");

    let mut raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() == 1 {
        let _ = Cli::command().print_help();
        println!();
        return;
    }
    if raw_args.len() == 2 {
        match raw_args[1].as_str() {
            "-version" => raw_args[1] = "--version".to_string(),
            "-help" => raw_args[1] = "--help".to_string(),
            _ => {}
        }
    }

    let cli = match Cli::try_parse_from(&raw_args) {
        Ok(cli) => cli,
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp => {
                let _ = err.print();
                return;
            }
            ErrorKind::InvalidSubcommand => {
                eprintln!("Unrecognized command: {err}");
                process::exit(1);
            }
            ErrorKind::UnknownArgument => {
                eprintln!("Unrecognized option: {err}");
                process::exit(1);
            }
            ErrorKind::ValueValidation => {
                eprintln!("Invalid value: {err}");
                process::exit(1);
            }
            _ => err.exit(),
        },
    };

    if cli.version {
        println!("{VERSION}");
        return;
    }

    let result = match cli.command {
        Some(Commands::Decode(args)) => cmd_decode(args),
        Some(Commands::Build(args)) => cmd_build(args),
        Some(Commands::InstallFramework(args)) => cmd_install_framework(args),
        Some(Commands::CleanFrameworks(args)) => {
            Framework::new(frame_list_clean_config(args)).clean_directory()
        }
        Some(Commands::ListFrameworks(args)) => cmd_list_frameworks(args),
        Some(Commands::PublicizeResources(args)) => cmd_publicize_resources(args),
        Some(Commands::Help) | None => {
            let _ = Cli::command().print_long_help();
            println!();
            Ok(())
        }
        Some(Commands::Version) => {
            println!("{VERSION}");
            Ok(())
        }
    };

    if let Err(err) = result {
        eprintln!("{err}");
        process::exit(1);
    }
}

fn cmd_decode(args: DecodeArgs) -> apkrs::Result<()> {
    let mut config = Config::new(VERSION);
    setup_verbosity(&mut config, &args.verbosity);

    let apk_file = args.apk_file.unwrap_or_else(|| {
        eprintln!("Input apk file was not specified.");
        process::exit(1);
    });

    config.forced = args.force;
    config.analysis_mode = args.match_original;
    if args.no_assets {
        config.decode_assets = DecodeAssets::None;
    }
    if let Some(jobs) = args.jobs {
        config.jobs = jobs;
    }
    config.framework_directory = args.frame_path;
    config.framework_tag = args.frame_tag;
    apply_library_files(&mut config, args.lib);

    if args.all_src {
        config.decode_sources = DecodeSources::Full;
    }
    if args.no_src {
        if args.all_src {
            print_conflict("-s/--no-src", "-a/--all-src");
        } else {
            config.decode_sources = DecodeSources::None;
        }
    }
    if args.no_debug_info {
        if args.no_src {
            print_conflict("--no-debug-info", "-s/--no-src");
        } else {
            config.baksmali_debug_mode = false;
        }
    }
    if args.no_res {
        config.decode_resources = DecodeResources::None;
    }
    if args.only_manifest {
        if args.no_res {
            print_conflict("--only-manifest", "-r/--no-res");
        } else {
            config.decode_resources = DecodeResources::OnlyManifest;
        }
    }
    if let Some(mode) = args.res_resolve_mode {
        if args.no_res {
            print_conflict("--res-resolve-mode", "-r/--no-res");
        } else if args.only_manifest {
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
    if args.keep_broken_res {
        if args.no_res {
            print_conflict("--keep-broken-res", "-r/--no-res");
        } else if args.only_manifest {
            print_conflict("--keep-broken-res", "--only-manifest");
        } else {
            config.keep_broken_resources = true;
        }
    }
    if args.ignore_raw_values {
        if args.no_res {
            print_conflict("--ignore-raw-values", "-r/--no-res");
        } else {
            config.ignore_raw_values = true;
        }
    }

    let out_dir = args.output.unwrap_or_else(|| {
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
    });

    ApkDecoder::new(&apk_file, config)?.decode(&out_dir)
}

fn cmd_build(args: BuildArgs) -> apkrs::Result<()> {
    let mut config = Config::new(VERSION);
    setup_verbosity(&mut config, &args.verbosity);

    config.forced = args.force;
    config.no_apk = args.no_apk;
    config.no_crunch = args.no_crunch;
    config.copy_original = args.copy_original;
    if let Some(jobs) = args.jobs {
        config.jobs = jobs;
    }
    config.framework_directory = args.frame_path;
    apply_library_files(&mut config, args.lib);

    if args.debuggable {
        if args.copy_original {
            print_conflict("--debuggable", "--copy-original");
        } else {
            config.debuggable = true;
        }
    }
    if args.net_sec_conf {
        if args.copy_original {
            print_conflict("--net-sec-conf", "--copy-original");
        } else {
            config.net_sec_conf = true;
        }
    }
    if let Some(aapt_bin) = args.aapt {
        if AaptManager::get_binary_version(Path::new(&aapt_bin))? == 1 {
            return Err(ApktoolError::msg("Legacy aapt is no longer supported."));
        }
        config.aapt_binary = Some(aapt_bin);
    }

    let out_file = if args.output.is_some() && args.no_apk {
        print_conflict("-o/--output", "--no-apk");
        None
    } else {
        args.output
    };

    ApkBuilder::new(&args.apk_dir, config)?.build(out_file.as_deref())
}

fn cmd_install_framework(args: InstallFrameworkArgs) -> apkrs::Result<()> {
    let mut config = Config::new(VERSION);
    setup_verbosity(&mut config, &args.verbosity);
    config.framework_directory = args.frame_path;
    config.framework_tag = args.frame_tag;

    let apk_file = args.apk_file.unwrap_or_else(|| {
        eprintln!("Input apk file was not specified.");
        process::exit(1);
    });

    Framework::new(config).install(&apk_file)?;
    Ok(())
}

fn cmd_list_frameworks(args: FrameListCleanArgs) -> apkrs::Result<()> {
    let config = frame_list_clean_config(args);
    for file in Framework::new(config).list_directory()? {
        if let Some(name) = file.file_name() {
            println!("{}", name.to_string_lossy());
        }
    }
    Ok(())
}

fn frame_list_clean_config(args: FrameListCleanArgs) -> Config {
    let mut config = Config::new(VERSION);
    setup_verbosity(&mut config, &args.verbosity);
    let has_tag = args.frame_tag.is_some();
    config.framework_directory = args.frame_path;
    config.framework_tag = args.frame_tag;
    if args.all {
        if has_tag {
            print_conflict("-a/--all", "-t/--frame-tag");
        } else {
            config.forced = true;
        }
    }
    config
}

fn cmd_publicize_resources(args: PublicizeResourcesArgs) -> apkrs::Result<()> {
    let mut config = Config::new(VERSION);
    setup_verbosity(&mut config, &args.verbosity);

    let arsc_file = args.arsc_file.unwrap_or_else(|| {
        eprintln!("Input arsc file was not specified.");
        process::exit(1);
    });
    Framework::new(config).publicize_resources(&arsc_file)
}

fn apply_library_files(config: &mut Config, libs: Vec<String>) {
    for entry in libs {
        if let Some((pkg, files)) = entry.split_once(':') {
            let list: Vec<String> = files.split(',').map(|s| s.to_string()).collect();
            config.library_files.insert(pkg.to_string(), list);
        }
    }
}

fn setup_verbosity(config: &mut Config, verbosity: &VerbosityArgs) {
    let mut level = LogLevel::Info;
    if verbosity.verbose {
        config.verbose = true;
        level = LogLevel::Debug;
    }
    if verbosity.quiet {
        if verbosity.verbose {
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
