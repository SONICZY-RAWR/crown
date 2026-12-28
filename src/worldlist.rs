const LEVEL_1: &[u8] = include_bytes!("../worldlist/1.txt");
const LEVEL_2: &[u8] = include_bytes!("../worldlist/2.txt");

pub fn parse(content: &str) -> Vec<String> {
    content
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.to_string())
        .collect()
}

pub fn load_built_in(level: u8) -> Option<Vec<String>> {
    let bytes = match level {
        1 => LEVEL_1,
        2 => LEVEL_2,
        _ => return None,
    };
    let text = String::from_utf8_lossy(bytes);
    Some(parse(&text))
}

pub fn built_in_path(level: u8) -> Option<&'static str> {
    match level {
        1 => Some("worldlist/1.txt"),
        2 => Some("worldlist/2.txt"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_trims_and_ignores_comments_and_blanks() {
        let sample = "\n # comment\nadmin\n login/ \n\n# another\nrobots.txt\n";
        assert_eq!(parse(sample), vec!["admin", "login/", "robots.txt"]);
    }

    #[test]
    fn built_in_path_returns_none_for_invalid_level() {
        assert_eq!(built_in_path(1), Some("worldlist/1.txt"));
        assert_eq!(built_in_path(2), Some("worldlist/2.txt"));
        assert_eq!(built_in_path(99), None);
    }
}
