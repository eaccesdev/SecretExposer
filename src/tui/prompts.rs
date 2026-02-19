use anyhow::Result;
use dialoguer::{Confirm, Select};

/// Ask the user to confirm sending disclosure messages.
pub fn confirm_send(bot_count: usize, chat_count: usize) -> Result<bool> {
    println!(
        "\n  Ready to send disclosure to {} chat(s) across {} bot(s).",
        console::style(chat_count).red().bold(),
        console::style(bot_count).red().bold(),
    );
    println!(
        "  {}",
        console::style("Messages will be sent FROM each exposed bot, proving the token is compromised.")
            .dim()
    );

    let confirmed = Confirm::new()
        .with_prompt("Proceed with sending?")
        .default(false)
        .interact()?;

    Ok(confirmed)
}

/// Interactive message prompt — choose default or custom.
pub fn prompt_message(default_msg: &str) -> Result<String> {
    println!("\n  {}", console::style("Disclosure Message").yellow().bold());

    let choices = vec!["Use default message", "Type custom message"];
    let selection = Select::new()
        .with_prompt("Choose message type")
        .items(&choices)
        .default(0)
        .interact()?;

    if selection == 0 {
        return Ok(default_msg.to_string());
    }

    println!("  Type your message below (Telegram HTML tags supported).");
    println!("  Type 'END' on its own line when finished.\n");

    let mut lines = Vec::new();
    loop {
        let mut input = String::new();
        print!("  │ ");
        use std::io::Write;
        std::io::stdout().flush()?;
        std::io::stdin().read_line(&mut input)?;

        let trimmed = input.trim();
        if trimmed.eq_ignore_ascii_case("END") {
            break;
        }
        lines.push(input.trim_end().to_string());
    }

    if lines.is_empty() {
        println!("  {} Empty message — using default.", console::style("⚠").yellow());
        return Ok(default_msg.to_string());
    }

    let custom = lines.join("\n");

    let use_it = Confirm::new()
        .with_prompt("Use this message?")
        .default(true)
        .interact()?;

    if use_it {
        Ok(custom)
    } else {
        // Recurse
        prompt_message(default_msg)
    }
}
