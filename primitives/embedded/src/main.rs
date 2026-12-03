#![no_std]
#![no_main]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(all(feature = "alloc", feature = "hex"))]
use alloc::string::ToString;
use core::panic::PanicInfo;

use bitcoin_primitives::block::Header;
#[cfg(feature = "alloc")]
use bitcoin_primitives::block::{Block, Unchecked};
use bitcoin_primitives::encoding::{self, Encode as _, EncoderByteIter};
use bitcoin_primitives::BlockHash;
use cortex_m_rt::entry;
use cortex_m_semihosting::{debug, hprintln};
#[cfg(feature = "alloc")]
use embedded_alloc::LlffHeap;

#[cfg(feature = "alloc")]
#[global_allocator]
static ALLOCATOR: LlffHeap = LlffHeap::empty();

#[cfg(feature = "alloc")]
const HEAP_SIZE: usize = 1024 * 64;

// Testnet block 000000000000045e0b1660b6445b5e5c5ab63c9a4f956be7e1e69be04fa4497b.
static BLOCK: &[u8] = include_bytes!(
    "../../tests/data/testnet_block_000000000000045e0b1660b6445b5e5c5ab63c9a4f956be7e1e69be04fa4497b.raw"
);

const BLOCK_HASH: BlockHash = BlockHash::from_byte_array([
    0x7b, 0x49, 0xa4, 0x4f, 0xe0, 0x9b, 0xe6, 0xe1, 0xe7, 0x6b, 0x95, 0x4f, 0x9a, 0x3c, 0xb6, 0x5a,
    0x5c, 0x5e, 0x5b, 0x44, 0xb6, 0x60, 0x16, 0x0b, 0x5e, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

#[cfg(feature = "hex")]
const BLOCK_HASH_HEX: &str = "000000000000045e0b1660b6445b5e5c5ab63c9a4f956be7e1e69be04fa4497b";

#[cfg(feature = "hex")]
const HEADER_HEX: &str = "000000202aa2f2ca794ccbd40c16e2f3333f6b8b683f9e7179b2c4d7490600000000000010bc26e70a2f672ad420a6153dd0c28b40a6002c55531bfc99bf8994a8e8f67e5503bd5750d4061a4ed90a70";

#[entry]
fn main() -> ! {
    #[cfg(feature = "alloc")]
    unsafe {
        ALLOCATOR.init(cortex_m_rt::heap_start() as usize, HEAP_SIZE)
    }

    let header_bytes = &BLOCK[..Header::SIZE];
    let header: Header = encoding::decode_from_slice(header_bytes).unwrap();
    assert_eq!(header.block_hash(), BLOCK_HASH);
    assert!(EncoderByteIter::new(header.encoder()).eq(header_bytes.iter().copied()));

    #[cfg(feature = "hex")]
    check_hex(&header);

    #[cfg(feature = "alloc")]
    check_block();

    // NOTE do not run this on hardware; it can corrupt OpenOCD state
    debug::exit(debug::EXIT_SUCCESS);
    loop {}
}

#[cfg(feature = "hex")]
fn check_hex(header: &Header) {
    let hash = BLOCK_HASH_HEX.parse::<BlockHash>().unwrap();
    hprintln!("block hash: {}", hash).unwrap();
    assert_eq!(hash, BLOCK_HASH);

    let decoded: Header = encoding::decode_from_hex(HEADER_HEX).unwrap();
    assert_eq!(decoded, *header);

    #[cfg(feature = "alloc")]
    assert_eq!(hash.to_string(), BLOCK_HASH_HEX);
}

#[cfg(feature = "alloc")]
fn check_block() {
    let block: Block<Unchecked> = encoding::decode_from_slice(BLOCK).unwrap();
    let block = block.validate().unwrap();
    hprintln!("transactions: {}", block.transactions().len()).unwrap();
    assert_eq!(block.block_hash(), BLOCK_HASH);
    assert_eq!(encoding::encode_to_vec(&block), BLOCK);
}

#[inline(never)]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let _ = hprintln!("{}", info);
    debug::exit(debug::EXIT_FAILURE);
    loop {}
}
