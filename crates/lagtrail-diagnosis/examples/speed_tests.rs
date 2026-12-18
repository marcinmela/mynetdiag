//! Prints the speed tests of the load rules' fixtures (S22, ADR 027) as JSON:
//!
//! ```sh
//! cargo run -p lagtrail-diagnosis --example speed_tests > fixtures/speed-tests.json
//! ```

fn main() {
    let reports = lagtrail_diagnosis::fixture::speed_reports();
    println!(
        "{}",
        serde_json::to_string_pretty(&reports).expect("speed tests serialize")
    );
}
