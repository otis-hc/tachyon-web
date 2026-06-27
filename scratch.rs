fn main() {
    let b = bytes::Bytes::from("hello");
    let v: Vec<u8> = Vec::from(b); // or b.into()
    let s = String::from_utf8(v).unwrap();
    println!("{}", s);
}
