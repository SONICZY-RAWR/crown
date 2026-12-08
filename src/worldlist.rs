pub fn load(path: &str) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| line.trim().to_string()) // FIX: `1` was parsed as an integer, not a binding.
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

pub fn built_in_path(level: u8) -> &'static str {
    match level {
        1 => "worldlist/1.txt",
        2 => "worldlist/2.txt",
        _ => panic!("invalid worldlist level {level}"),
    }
}