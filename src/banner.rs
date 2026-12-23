use colored::Colorize;

pub fn print_banner() {
    let art = r#"
                     ___       __       ___
               _____/   \_____/  \_____/   \_____
            .-'     \    \   /    \   /    /     '-.
          .'   .-.   \    \ /      \ /    /   .-.   '.
         /    /   \   \   (  (o) (o)  )  /   /   \    \
        |    |     |   \   \   .--.   / /   |     |    |
        |    |     |    \   '-'    '-' /    |     |    |
         \    \___/      '.  /| || |\ .'      \___/   /
          '-._____.--'     \/ | || | \/     '--._____.-'
                         .-'  | || |  '-.
                        /  /| | || | |\  \
                       |  / | | || | | \  |
                       | |  | | || | |  | |
                        \ \  \ \||/ /  / /
                         '-\  '-''-'  /-'
                            '._    _.'
                               '""'
    "#;

    println!("{}", art.bright_green());
    println!(
        "  {}  {}",
        "LetmetakeOverIT".bright_cyan().bold(),
        "v0.1.0 | Ph'nglui mglw'nafh Cthulhu".dimmed()
    );
    println!(
        "  {}\n",
        "criada por Chronos".bright_yellow().bold()
    );
}
