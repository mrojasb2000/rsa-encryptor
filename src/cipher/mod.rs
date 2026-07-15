pub mod rsa;
pub mod rot13;

use std::error::Error;

pub trait Cipher {
    fn original_string(&self) -> Result<String, Box<dyn Error>>;
    fn encrypted_string(&self) -> Result<String, Box<dyn Error>>;
}
