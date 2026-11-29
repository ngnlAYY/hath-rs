//! 后量子的密钥交换 X25519MLKEM768：ML-KEM-768 和 X25519 各做一遍，得到的两份密钥接起来用。
//! 今天录下来的流量，哪天有了破得了 X25519 的量子计算机也还是解不开；ML-KEM 万一出了岔子，
//! 也还有 X25519 兜着。hath-rust 靠 aws-lc 提供这一组，这里用纯 Rust 的 ml-kem。
//!
//! 两头各自送出去的那一份，和最后得到的密钥，都是 ML-KEM 的在前、X25519 的在后
//! （draft-ietf-tls-ecdhe-mlkem）。

use ml_kem::MlKem768;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use rustls::crypto::ring::kx_group::X25519;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

/// ML-KEM-768 的公钥有这么多字节；发起握手的那一头送出的那一份里，它在前面。
const ENCAPSULATION_KEY_LEN: usize = 1184;

/// ML-KEM-768 的密文有这么多字节；答复握手的那一头送出的那一份里，它在前面。
const CIPHERTEXT_LEN: usize = 1088;

/// 对端送来的那一份不成样子。
const INVALID_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// X25519MLKEM768 这一组。服务用它答复握手；扮访客来压测的程序拿它发起握手。
#[derive(Debug)]
pub struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = X25519.start()?;
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let share = [encapsulation_key.to_bytes().as_slice(), classical.pub_key()].concat();
        Ok(Box::new(Started { classical, decapsulation_key, share }))
    }

    fn start_and_complete(&self, share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (key, classical) =
            share.split_at_checked(ENCAPSULATION_KEY_LEN).ok_or(INVALID_SHARE)?;
        // 公钥里有不在范围内的数的话，这里就认出来了
        let key = EncapsulationKey::new_from_slice(key).map_err(|_| INVALID_SHARE)?;
        let classical = X25519.start_and_complete(classical)?;
        let (ciphertext, secret) = key.encapsulate();
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [ciphertext.as_slice(), &classical.pub_key].concat(),
            secret: [secret.as_slice(), classical.secret.secret_bytes()].concat().into(),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// 发起握手的那一头：自己的那一份已经备好，等着对端的。
struct Started {
    classical: Box<dyn ActiveKeyExchange>,
    decapsulation_key: DecapsulationKey,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Started {
    fn complete(self: Box<Self>, share: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, classical) =
            share.split_at_checked(CIPHERTEXT_LEN).ok_or(INVALID_SHARE)?;
        let secret =
            self.decapsulation_key.decapsulate_slice(ciphertext).map_err(|_| INVALID_SHARE)?;
        let classical = self.classical.complete(classical)?;
        Ok([secret.as_slice(), classical.secret_bytes()].concat().into())
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_ends_arrive_at_the_same_secret() {
        let started = X25519MlKem768.start().unwrap();
        assert_eq!(started.pub_key().len(), 1184 + 32);

        let answered = X25519MlKem768.start_and_complete(started.pub_key()).unwrap();
        assert_eq!(answered.group, NamedGroup::X25519MLKEM768);
        assert_eq!(answered.pub_key.len(), 1088 + 32);
        assert_eq!(answered.secret.secret_bytes().len(), 32 + 32);

        let secret = started.complete(&answered.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), answered.secret.secret_bytes());
    }

    #[test]
    fn the_answer_has_the_ml_kem_half_first_and_the_x25519_half_after_it() {
        // 发起的这一头不经上面的代码，两半各自来做
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let classical = X25519.start().unwrap();
        let share = [encapsulation_key.to_bytes().as_slice(), classical.pub_key()].concat();

        let answered = X25519MlKem768.start_and_complete(&share).unwrap();

        let (ciphertext, classical_share) = answered.pub_key.split_at(1088);
        let (first, second) = answered.secret.secret_bytes().split_at(32);
        assert_eq!(decapsulation_key.decapsulate_slice(ciphertext).unwrap().as_slice(), first);
        assert_eq!(classical.complete(classical_share).unwrap().secret_bytes(), second);
    }

    #[test]
    fn a_share_that_is_out_of_shape_is_turned_down() {
        let started = X25519MlKem768.start().unwrap();
        let share = started.pub_key().to_vec();
        for odd in [&share[..1215], &[share.as_slice(), &[0]].concat(), &share[..32], &[]] {
            assert!(X25519MlKem768.start_and_complete(odd).is_err(), "{} bytes", odd.len());
        }
        // 长度对，可是公钥里的数都超出了范围
        let mut out_of_range = share.clone();
        out_of_range[..1152].fill(0xff);
        assert!(X25519MlKem768.start_and_complete(&out_of_range).is_err());

        let answer = X25519MlKem768.start_and_complete(&share).unwrap().pub_key;
        for odd in [&answer[..1119], &[answer.as_slice(), &[0]].concat(), &[]] {
            let started = X25519MlKem768.start().unwrap();
            assert!(started.complete(odd).is_err(), "{} bytes", odd.len());
        }
    }
}
