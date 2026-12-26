use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

static LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn set_level(level: LogLevel) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

#[inline]
pub fn level() -> LogLevel {
    match LEVEL.load(Ordering::Relaxed) {
        0 => LogLevel::Off,
        1 => LogLevel::Error,
        2 => LogLevel::Warn,
        3 => LogLevel::Info,
        _ => LogLevel::Debug,
    }
}

#[inline]
pub fn enabled(lvl: LogLevel) -> bool {
    (lvl as u8) <= LEVEL.load(Ordering::Relaxed)
}

pub fn log_msg(lvl: LogLevel, msg: std::fmt::Arguments<'_>) {
    if !enabled(lvl) {
        return;
    }
    match lvl {
        LogLevel::Error => {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "E: {msg}");
        }
        LogLevel::Warn => {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "W: {msg}");
        }
        LogLevel::Info => {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "I: {msg}");
        }
        LogLevel::Debug => {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "D: {msg}");
        }
        LogLevel::Off => {}
    }
}

#[macro_export]
macro_rules! log_i {
    ($($arg:tt)*) => {
        if $crate::log::enabled($crate::log::LogLevel::Info) {
            $crate::log::log_msg($crate::log::LogLevel::Info, format_args!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! log_w {
    ($($arg:tt)*) => {
        if $crate::log::enabled($crate::log::LogLevel::Warn) {
            $crate::log::log_msg($crate::log::LogLevel::Warn, format_args!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! log_e {
    ($($arg:tt)*) => {
        if $crate::log::enabled($crate::log::LogLevel::Error) {
            $crate::log::log_msg($crate::log::LogLevel::Error, format_args!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! log_d {
    ($($arg:tt)*) => {
        if $crate::log::enabled($crate::log::LogLevel::Debug) {
            $crate::log::log_msg($crate::log::LogLevel::Debug, format_args!($($arg)*));
        }
    };
}
