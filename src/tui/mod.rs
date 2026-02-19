pub mod prompts;
pub mod tables;

use console::style;
use regex::Regex;

/// Print the ASCII banner.
pub fn print_banner() {
    let banner = r#"
 ███████╗███████╗ ██████╗██████╗ ███████╗████████╗
 ██╔════╝██╔════╝██╔════╝██╔══██╗██╔════╝╚══██╔══╝
 ███████╗█████╗  ██║     ██████╔╝█████╗     ██║
 ╚════██║██╔══╝  ██║     ██╔══██╗██╔══╝     ██║
 ███████║███████╗╚██████╗██║  ██║███████╗   ██║
 ╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝   ╚═╝
"#;

    println!("{}", style(banner).red().bold());
    println!(
        "{}",
        style("     ╔═════════════════════════════════════╗").white().bold()
    );
    println!(
        "{}",
        style("     ║  S E C R E T   E X P O S E R  v0.1 ║").white().bold()
    );
    println!(
        "{}",
        style("     ║  Continuous OSINT • Rust Edition     ║").white().bold()
    );
    println!(
        "{}",
        style("     ╚═════════════════════════════════════╝").white().bold()
    );
    println!();
}

/// Parse an interval string like "30s", "5m", "1h" into seconds.
pub fn parse_interval(s: &str) -> u64 {
    let s = s.trim().to_lowercase();
    let re = Regex::new(r"^(\d+)\s*(s|sec|seconds?|m|min|minutes?|h|hr|hours?)?$").unwrap();

    if let Some(caps) = re.captures(&s) {
        let value: u64 = caps[1].parse().unwrap_or(60);
        let unit = caps.get(2).map(|m| m.as_str()).unwrap_or("s");

        if unit.starts_with('h') {
            return value * 3600;
        } else if unit.starts_with('m') {
            return value * 60;
        }
        return value;
    }

    // Fallback: try parsing as plain seconds
    s.parse().unwrap_or(60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_interval() {
        assert_eq!(parse_interval("30s"), 30);
        assert_eq!(parse_interval("5m"), 300);
        assert_eq!(parse_interval("1h"), 3600);
        assert_eq!(parse_interval("90"), 90);
        assert_eq!(parse_interval("2 min"), 120);
        assert_eq!(parse_interval("1 hour"), 3600);
    }
}
