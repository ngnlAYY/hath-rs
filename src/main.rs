use hath_rs::{CLIENT_BUILD, CLIENT_VERSION};

fn main() {
    println!(
        "Hentai@Home {CLIENT_VERSION} (Build {CLIENT_BUILD}) [hath-rs {}]",
        env!("CARGO_PKG_VERSION")
    );
}
