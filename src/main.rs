mod console;

use clap::Parser;
use std::fs::File;
use std::io::{self, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use ultimate_pcap::i18n::{fmt, t, Lang};
use ultimate_pcap::report::{self, Style};
use ultimate_pcap::settings::Settings;
use ultimate_pcap::{analyze, capture, server, Options};

/// Automatic analysis of packet captures for CTF forensics
#[derive(Parser)]
#[command(name = "upcap", version)]
struct Cli {
    /// Capture file (pcap, pcapng, or gzip-compressed); `-` reads from stdin
    file: Option<PathBuf>,

    /// Open the graphical interface in the browser
    #[arg(short, long)]
    gui: bool,

    /// Flag format, repeatable: picoCTF, ARA{...}, re:HTB\{[a-f0-9]{32}\}
    #[arg(short = 'f', long = "format-flag", value_name = "FORMAT")]
    format_flag: Vec<String>,

    /// Also try single-byte XOR when searching for flags
    #[arg(long)]
    xor: bool,

    /// Save transferred files, decoded data, and USB drawings to this folder
    #[arg(short = 'x', long, value_name = "DIR")]
    extract: Option<PathBuf>,

    /// Save the results as JSON (`-` for stdout)
    #[arg(long, value_name = "FILE")]
    json: Option<PathBuf>,

    /// Show all findings in full length
    #[arg(short, long)]
    all: bool,

    /// Language for this run
    #[arg(long, value_enum, value_name = "LANG")]
    lang: Option<Lang>,

    /// Save the language for all future runs
    #[arg(long, value_enum, value_name = "LANG")]
    set_lang: Option<Lang>,

    /// Port of the graphical interface (default: any free port)
    #[arg(long, default_value_t = 0, value_name = "PORT")]
    port: u16,

    /// Do not open the browser automatically
    #[arg(long)]
    no_browser: bool,

    /// Turn off colors
    #[arg(long)]
    no_color: bool,
}

fn read(path: &Path, lang: Lang) -> Result<Vec<u8>, String> {
    let wrap = |e: io::Error| fmt(lang, "err.read", &[&format!("{}: {e}", path.display())]);
    let mut data = vec![];
    let source: Box<dyn Read> = if path.as_os_str() == "-" { Box::new(io::stdin().lock()) } else { Box::new(File::open(path).map_err(wrap)?) };
    source.take(capture::MAX_INPUT + 1).read_to_end(&mut data).map_err(wrap)?;
    if data.len() as u64 > capture::MAX_INPUT {
        return Err(t(lang, "err.too_large").into());
    }
    Ok(data)
}

fn run(cli: &Cli, settings: &mut Settings) -> Result<(), String> {
    if let Some(l) = cli.set_lang {
        settings.language = l;
        settings.save().map_err(|e| fmt(l, "err.settings", &[&e.to_string()]))?;
        eprintln!("{}", t(l, "cli.lang_saved"));
        if cli.file.is_none() && !cli.gui {
            return Ok(());
        }
    }
    let lang = cli.lang.unwrap_or(settings.language);
    let mut opt = settings.options();
    if !cli.format_flag.is_empty() {
        opt.formats.clone_from(&cli.format_flag);
    }
    opt.xor |= cli.xor;

    let loaded = match &cli.file {
        Some(path) => {
            let name = path.file_name().map_or("stdin".into(), |n| n.to_string_lossy().into_owned());
            Some((name, read(path, lang)?))
        }
        None if cli.gui => None,
        None => return Err(t(lang, "err.no_file").into()),
    };
    if cli.gui {
        // Options of this run apply to the interface as well, without being saved.
        settings.language = lang;
        settings.formats.clone_from(&opt.formats);
        settings.xor = opt.xor;
        return server::run(settings.clone(), loaded, cli.port, !cli.no_browser).map_err(|e| fmt(lang, "err.server", &[&e]));
    }
    let (name, data) = loaded.expect("checked above");
    results(cli, lang, &name, data, &opt)
}

fn results(cli: &Cli, lang: Lang, name: &str, data: Vec<u8>, opt: &Options) -> Result<(), String> {
    let rep = analyze(name, data, opt).map_err(|e| t(lang, &format!("err.{e}")).to_string())?;
    let write_error = |e: io::Error| fmt(lang, "err.write", &[&e.to_string()]);
    let ignore_pipe = |r: io::Result<()>| match r {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        r => r.map_err(write_error),
    };
    let to_stdout = cli.json.as_deref().is_some_and(|p| p.as_os_str() == "-");
    if let Some(path) = &cli.json {
        let v = report::to_json(&rep, lang);
        if to_stdout {
            ignore_pipe(serde_json::to_writer_pretty(io::stdout().lock(), &v).map_err(Into::into))?;
        } else {
            let mut f = BufWriter::new(File::create(path).map_err(write_error)?);
            serde_json::to_writer_pretty(&mut f, &v).map_err(|e| write_error(e.into()))?;
            f.flush().map_err(write_error)?;
        }
    }
    if !to_stdout {
        let color = io::stdout().is_terminal() && !cli.no_color && std::env::var_os("NO_COLOR").is_none() && console::enable_colors();
        let mut out = BufWriter::new(io::stdout().lock());
        ignore_pipe(report::render(&mut out, &rep, lang, &Style { color, all: cli.all }).and_then(|()| out.flush()))?;
    }
    if let Some(dir) = &cli.extract {
        let n = report::save(&rep, dir).map_err(write_error)?;
        eprintln!(" {}\n {}", fmt(lang, "cli.saved", &[&n.to_string(), &dir.display().to_string()]), t(lang, "cli.unsafe"));
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut cli = Cli::parse();
    let mut settings = Settings::load();
    // Started from the Windows file manager with nothing but an optional file: results printed to the
    // window would disappear with it, so show the interface.
    let only_file = std::env::args_os().len() == 1 + usize::from(cli.file.is_some());
    let from_explorer = only_file && io::stdin().is_terminal() && io::stdout().is_terminal() && console::own_window();
    cli.gui |= from_explorer;
    match run(&cli, &mut settings) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("upcap: {e}");
            if from_explorer {
                eprintln!("{}", t(settings.language, "cli.enter"));
                let _ = io::stdin().read_line(&mut String::new());
            }
            ExitCode::FAILURE
        }
    }
}
