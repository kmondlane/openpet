fn main() {
    let city = std::env::args().nth(1).unwrap_or_else(|| "Boston".into());
    println!("{city}: probably cold.");
}
