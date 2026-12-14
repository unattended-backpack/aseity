fn main() {
    let map = hub::upstream_replacements();
    for key in std::env::args().skip(1) {
        let k = format!("{key}_PLACEHOLDER");
        println!("{key} = {}", map.get(&k).or_else(|| map.get(&key)).map_or("?", String::as_str));
    }
}
