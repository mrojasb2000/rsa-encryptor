use rand::rngs::OsRng;
use rsa::{PaddingScheme, PublicKey, RsaPrivateKey};
use std::error::Error;

const KEY_SIZE: usize = 2048;

pub struct Rsa {
    // Private field
    data: String,
    // data encrypted
    private_key: RsaPrivateKey,
}

// Constructor
impl Rsa {
    // Consider it as a static method
    pub fn new(input: String) -> Result<Self, Box<dyn Error>> {
        // random number generator
        let mut rng = OsRng;
        // RSA private key 
        let private_key = RsaPrivateKey::new(&mut rng, KEY_SIZE)?;
        // RSA public key from a private key
        let public_key = private_key.to_public_key();
        // Get bytes from input string
        let input_bytes = input.as_bytes();
        // Encrypt data with RSA public key
        let encrypted_data = public_key.encrypt(&mut rng, PaddingScheme::new_pkcs1v15_encrypt(), input_bytes)?;
        // Encode encrypted data in base64 
        let encoded_data = base64::encode(encrypted_data);
        Ok(Self {
            data: encoded_data,
            private_key,
        })
    }
}

// Implement trait cipher
impl super::Cipher for Rsa {
    fn original_string(&self) -> Result<String, Box<dyn Error>> {
        let decoded_data = base64::decode(&self.data)?;
        let decrypted_data = self
            .private_key
            .decrypt(PaddingScheme::new_pkcs1v15_encrypt(), &decoded_data)?;
        Ok(String::from_utf8(decrypted_data)?)
    }

    fn encrypted_string(&self) -> Result<String, Box<dyn Error>> {
        Ok(String::from(&self.data))
    }
}