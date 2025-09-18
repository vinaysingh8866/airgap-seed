use anyhow::{anyhow, Result};
use clap::Parser;
use crossterm::{execute, terminal::{enable_raw_mode, disable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen, Clear, ClearType}};
use ratatui::{Terminal, backend::CrosstermBackend, widgets::{Block, Borders, Paragraph}, layout::{Layout, Constraint, Direction}, text::{Span, Line}};
use std::{io::{self, stdout, Write}, time::Duration, fs::File};
use sha2::{Sha256, Digest};
use hex::encode as hex_encode;
use airgap_seed::{generate_mnemonic_and_seed, derive_eth_key_from_mnemonic, AirgapSeedIdentity};
use libc::{rlimit, setrlimit, RLIMIT_CORE, mlockall, munlockall, MCL_CURRENT, MCL_FUTURE};
use signal_hook::consts::signal::{SIGINT, SIGTERM};
use signal_hook::flag as signal_flag;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use secrecy::ExposeSecret;
use zeroize::Zeroize;
use std::io::IsTerminal;

#[derive(Parser)]
#[command(name = "airgap-seed", version, about = "Generate Ethereum keys safely (shows once, leaves no traces)")]
struct Cli {
    /// Print the SHA-256 hash of this exact running binary and exit
    #[arg(long)]
    self_hash: bool,

    /// Exit 0 only if the running binary's SHA-256 matches this value
    #[arg(long)]
    verify: Option<String>,

    /// Override safety checks (tmux/screen/SSH/non-TTY). Not recommended.
    #[arg(long)]
    force: bool,
}

fn main() -> Result<()> {
    harden_process();
    let term_guard = TerminalGuard::enter()?;
    let cli = Cli::parse();

    if cli.self_hash {
        let h = self_hash()?;
        println!("{}", h);
        return Ok(());
    }
    if let Some(expected) = cli.verify {
        let h = self_hash()?;
        let id = AirgapSeedIdentity::current();
        if h.eq_ignore_ascii_case(&expected) && id.matches_source_hash(id.source_hash) {
            return Ok(());
        }
        return Err(anyhow!("hash mismatch"));
    }

    if !cli.force {
        if risky_env_detected() {
            eprintln!("Refusing to run in tmux/screen or unknown multiplexer. Use --force to override.");
            return Err(anyhow!("risky terminal environment"));
        }
        if std::env::var("SSH_CONNECTION").is_ok() || std::env::var("SSH_TTY").is_ok() {
            eprintln!("Refusing to run over SSH. Use --force to override.");
            return Err(anyhow!("ssh session detected"));
        }
        let stdout_is_tty = std::io::stdout().is_terminal();
        let stdin_is_tty = std::io::stdin().is_terminal();
        if !stdout_is_tty || !stdin_is_tty {
            eprintln!("Refusing to run without a TTY. Use --force to override.");
            return Err(anyhow!("not a TTY"));
        }
    }

    run_tui()?;
    drop(term_guard);
    Ok(())
}

// Best-effort detection of terminal multiplexers that may persist alternate-screen content
fn risky_env_detected() -> bool {
    std::env::var("TMUX").is_ok() || std::env::var("STY").is_ok() || std::env::var("TERM_PROGRAM").map(|p| p.contains("tmux")).unwrap_or(false)
}

// Process-level hardening; failures are tolerated to avoid leaking errors
fn harden_process() {
    unsafe {
        let lim = rlimit { rlim_cur: 0, rlim_max: 0 };
        let _ = setrlimit(RLIMIT_CORE, &lim);
        let _ = mlockall(MCL_CURRENT | MCL_FUTURE);
    }
    std::env::set_var("RUST_BACKTRACE", "0");
    // Restrictive umask 077
    #[cfg(unix)]
    unsafe { libc::umask(0o077); }
    // Linux-specific prctl hardening
    #[cfg(target_os = "linux")]
    unsafe {
        const PR_SET_DUMPABLE: i32 = 4;
        const PR_SET_NO_NEW_PRIVS: i32 = 38;
        let _ = libc::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
        let _ = libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    }
}

// Compute the SHA-256 of the currently-running binary from disk
fn self_hash() -> Result<String> {
    let path = std::env::current_exe()?;
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher)?;
    let digest = hasher.finalize();
    Ok(hex_encode(digest))
}

// Minimal TUI that shows the secrets once, then wipes the screen
fn run_tui() -> Result<()> {
    let mut stdout = stdout();
    enable_raw_mode()?;
    execute!(stdout, EnterAlternateScreen, Clear(ClearType::All))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    // Generate first secrets
    let mut mnemonic = generate_mnemonic_and_seed(12, None)?.0;
    let mut sk_addr = derive_eth_key_from_mnemonic(&mnemonic, None, "m/44'/60'/0'/0/0")?;

    // Allow Ctrl-C/TERM to trigger a clean exit that wipes the screen
    let term_now = Arc::new(AtomicBool::new(false));
    signal_flag::register(SIGINT, Arc::clone(&term_now))?;
    signal_flag::register(SIGTERM, Arc::clone(&term_now))?;

    let mut reveal_until: Option<std::time::Instant> = None;

    loop {
        if term_now.load(Ordering::Relaxed) { break; }

        // Render
        let addr = &sk_addr.1;
        terminal.draw(|f| {
            let size = f.size();
            let block = Block::default().title("Airgap Seed").borders(Borders::ALL);
            let chunks = Layout::default().direction(Direction::Vertical).constraints([
                Constraint::Min(1),
                Constraint::Length(1),
            ]).split(size);
            let mut lines: Vec<Line> = Vec::new();
            if reveal_until.is_some() {
                let mut sk_bytes = sk_addr.0.expose_secret().clone();
                lines.push(Line::from(Span::raw(format!("Address: {}", addr))));
                lines.push(Line::from(Span::raw(format!("Mnemonic: {}", &*mnemonic))));
                lines.push(Line::from(Span::raw(format!("Private key (hex): 0x{}", hex_encode(&sk_bytes)))));
                sk_bytes.zeroize();
            } else {
                lines.push(Line::from(Span::raw("Write down your mnemonic and private key.")));
                lines.push(Line::from(Span::raw(format!("Address: {}", addr))));
                lines.push(Line::from(Span::raw("Mnemonic: [hidden]")));
                lines.push(Line::from(Span::raw("Private key: [hidden]")));
            }
            let footer = Paragraph::new(vec![Line::from(Span::raw("[n] new  [space] reveal  [q] quit"))]);
            let para = Paragraph::new(lines).block(block);
            f.render_widget(para, chunks[0]);
            f.render_widget(footer, chunks[1]);
        })?;

        if let Some(deadline) = reveal_until {
            if std::time::Instant::now() >= deadline { reveal_until = None; }
        }

        if crossterm::event::poll(Duration::from_millis(200))? {
            if let crossterm::event::Event::Key(k) = crossterm::event::read()? {
                match k.code {
                    crossterm::event::KeyCode::Char('q') => break,
                    crossterm::event::KeyCode::Char('n') => {
                        // regenerate
                        drop(sk_addr);
                        mnemonic = generate_mnemonic_and_seed(12, None)?.0;
                        sk_addr = derive_eth_key_from_mnemonic(&mnemonic, None, "m/44'/60'/0'/0/0")?;
                        reveal_until = None;
                    }
                    crossterm::event::KeyCode::Char(' ') => {
                        if reveal_until.is_some() {
                            reveal_until = None;
                        } else {
                            reveal_until = Some(std::time::Instant::now() + Duration::from_secs(30));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // Purge scrollback and leave alternate screen so nothing remains in history
    let mut out = io::stdout();
    // CSI 3 J = erase scrollback buffer where supported
    write!(out, "\x1b[3J")?;
    execute!(out, Clear(ClearType::All))?;
    execute!(out, LeaveAlternateScreen)?;
    disable_raw_mode()?;
    unsafe { let _ = munlockall(); }
    Ok(())
}

// Ensures terminal cleanup happens even if we exit early (RAII)
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        // Constructed early so Drop always runs on any return path
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = write!(out, "\x1b[3J");
        let _ = execute!(out, Clear(ClearType::All));
        let _ = execute!(out, LeaveAlternateScreen);
        unsafe { let _ = munlockall(); }
    }
}


