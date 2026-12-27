use crate::json::{Value, hex_lower};
use crate::script::{OP_1NEGATE, OP_16, OP_CHECKMULTISIG, OP_CHECKSIG, OP_PUSHDATA4, OP_RETURN};

const NUMBER_PUSH_SIZE_MAX: usize = 4;

const OPCODE_FIRST_NAMED: u8 = OP_16 + 1;

const OPCODE_NAMES: [&str; 90] = [
    "OP_NOP",
    "OP_VER",
    "OP_IF",
    "OP_NOTIF",
    "OP_VERIF",
    "OP_VERNOTIF",
    "OP_ELSE",
    "OP_ENDIF",
    "OP_VERIFY",
    "OP_RETURN",
    "OP_TOALTSTACK",
    "OP_FROMALTSTACK",
    "OP_2DROP",
    "OP_2DUP",
    "OP_3DUP",
    "OP_2OVER",
    "OP_2ROT",
    "OP_2SWAP",
    "OP_IFDUP",
    "OP_DEPTH",
    "OP_DROP",
    "OP_DUP",
    "OP_NIP",
    "OP_OVER",
    "OP_PICK",
    "OP_ROLL",
    "OP_ROT",
    "OP_SWAP",
    "OP_TUCK",
    "OP_CAT",
    "OP_SUBSTR",
    "OP_LEFT",
    "OP_RIGHT",
    "OP_SIZE",
    "OP_INVERT",
    "OP_AND",
    "OP_OR",
    "OP_XOR",
    "OP_EQUAL",
    "OP_EQUALVERIFY",
    "OP_RESERVED1",
    "OP_RESERVED2",
    "OP_1ADD",
    "OP_1SUB",
    "OP_2MUL",
    "OP_2DIV",
    "OP_NEGATE",
    "OP_ABS",
    "OP_NOT",
    "OP_0NOTEQUAL",
    "OP_ADD",
    "OP_SUB",
    "OP_MUL",
    "OP_DIV",
    "OP_MOD",
    "OP_LSHIFT",
    "OP_RSHIFT",
    "OP_BOOLAND",
    "OP_BOOLOR",
    "OP_NUMEQUAL",
    "OP_NUMEQUALVERIFY",
    "OP_NUMNOTEQUAL",
    "OP_LESSTHAN",
    "OP_GREATERTHAN",
    "OP_LESSTHANOREQUAL",
    "OP_GREATERTHANOREQUAL",
    "OP_MIN",
    "OP_MAX",
    "OP_WITHIN",
    "OP_RIPEMD160",
    "OP_SHA1",
    "OP_SHA256",
    "OP_HASH160",
    "OP_HASH256",
    "OP_CODESEPARATOR",
    "OP_CHECKSIG",
    "OP_CHECKSIGVERIFY",
    "OP_CHECKMULTISIG",
    "OP_CHECKMULTISIGVERIFY",
    "OP_NOP1",
    "OP_CHECKLOCKTIMEVERIFY",
    "OP_CHECKSEQUENCEVERIFY",
    "OP_NOP4",
    "OP_NOP5",
    "OP_NOP6",
    "OP_NOP7",
    "OP_NOP8",
    "OP_NOP9",
    "OP_NOP10",
    "OP_CHECKSIGADD",
];

const DESCRIPTOR_CHARSET: &[u8; 95] = b"0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";

const DESCRIPTOR_CHECKSUM_LENGTH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PushText {
    Hex,
    HexAndSighash,
}

pub(crate) fn script_sig_json(script_sig: &[u8]) -> Value {
    let push = if script_sig.first() == Some(&OP_RETURN)
        || script_sig.len() > crate::script::SCRIPT_SIZE_MAX
    {
        PushText::Hex
    } else {
        PushText::HexAndSighash
    };
    Value::Object(vec![
        (String::from("asm"), Value::String(asm(script_sig, push))),
        (String::from("hex"), Value::String(hex_lower(script_sig))),
    ])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScriptHex {
    Include,
    Omit,
}

pub(crate) fn script_pubkey_json(script: &[u8], network: crate::chainparams::Network) -> Value {
    Value::Object(script_pubkey_fields(script, network, ScriptHex::Include))
}

pub(crate) fn script_pubkey_fields(
    script: &[u8],
    network: crate::chainparams::Network,
    script_hex: ScriptHex,
) -> Vec<(String, Value)> {
    let address = crate::address::from_script_pubkey(script, network);
    let desc = with_checksum(descriptor(script, address.as_deref()));
    script_pubkey_fields_with_desc(script, address, desc, script_hex)
}

pub(crate) fn segwit_script_pubkey_fields(
    segwit_script: &[u8],
    multisig_redeem_script: Option<&[u8]>,
    network: crate::chainparams::Network,
) -> Vec<(String, Value)> {
    assert!(crate::script::witness_program(segwit_script).is_some());
    let address = crate::address::from_script_pubkey(segwit_script, network);
    assert!(address.is_some());
    let desc = match multisig_redeem_script {
        Some(redeem_script) => {
            let inner = descriptor(redeem_script, None);
            assert!(inner.starts_with("multi("));
            with_checksum(format!("wsh({inner})"))
        }
        None => with_checksum(descriptor(segwit_script, address.as_deref())),
    };
    script_pubkey_fields_with_desc(segwit_script, address, desc, ScriptHex::Include)
}

fn script_pubkey_fields_with_desc(
    script: &[u8],
    address: Option<String>,
    desc: String,
    script_hex: ScriptHex,
) -> Vec<(String, Value)> {
    let mut fields = vec![
        (
            String::from("asm"),
            Value::String(asm(script, PushText::Hex)),
        ),
        (String::from("desc"), Value::String(desc)),
    ];
    match script_hex {
        ScriptHex::Include => {
            fields.push((String::from("hex"), Value::String(hex_lower(script))));
        }
        ScriptHex::Omit => {}
    }
    if let Some(address) = address {
        fields.push((String::from("address"), Value::String(address)));
    }
    fields.push((
        String::from("type"),
        Value::String(String::from(crate::rpc::script_pubkey_type(script))),
    ));
    fields
}

fn asm(script: &[u8], push: PushText) -> String {
    let mut words = Vec::new();
    let mut remaining = script;
    while !remaining.is_empty() {
        let Some((opcode, data)) = crate::script::next_op(&mut remaining) else {
            words.push(String::from("[error]"));
            break;
        };
        words.push(match opcode {
            0..=OP_PUSHDATA4 if data.len() <= NUMBER_PUSH_SIZE_MAX => push_number(data).to_string(),
            0..=OP_PUSHDATA4 => push_text(data, push),
            OP_1NEGATE..=OP_16 => small_opcode_name(opcode),
            0xff => String::from("OP_INVALIDOPCODE"),
            _ => String::from(
                OPCODE_NAMES
                    .get(usize::from(opcode - OPCODE_FIRST_NAMED))
                    .copied()
                    .unwrap_or("OP_UNKNOWN"),
            ),
        });
    }
    words.join(" ")
}

fn small_opcode_name(opcode: u8) -> String {
    if opcode == crate::script::OP_1_OFFSET {
        String::from("OP_RESERVED")
    } else {
        (i16::from(opcode) - i16::from(crate::script::OP_1_OFFSET)).to_string()
    }
}

fn push_number(data: &[u8]) -> i64 {
    let Some((&last, low)) = data.split_last() else {
        return 0;
    };
    let magnitude = low.iter().rev().fold(i64::from(last & 0x7f), |sum, &byte| {
        sum * 256 + i64::from(byte)
    });
    if last & 0x80 == 0 {
        magnitude
    } else {
        -magnitude
    }
}

fn push_text(data: &[u8], push: PushText) -> String {
    if push == PushText::HexAndSighash
        && let Some((der, name)) = crate::script::split_sighash_name(data)
    {
        return format!("{}[{name}]", hex_lower(der));
    }
    hex_lower(data)
}

fn descriptor(script: &[u8], address: Option<&str>) -> String {
    match script {
        [size, key @ .., OP_CHECKSIG]
            if usize::from(*size) == key.len() && is_descriptor_key(key) =>
        {
            return format!("pk({})", hex_lower(key));
        }
        [body @ .., OP_CHECKMULTISIG] => {
            if let Some((required, keys)) = crate::rpc::multisig(body)
                && keys.iter().all(|key| is_descriptor_key(key))
            {
                let keys: Vec<String> = keys.into_iter().map(hex_lower).collect();
                return format!("multi({required},{})", keys.join(","));
            }
        }
        _ => {}
    }
    if let Some(crate::script::WitnessProgram::Taproot(key)) =
        crate::script::witness_program(script)
        && secp256k1::XOnlyPublicKey::from_byte_array(key).is_ok()
    {
        return format!("rawtr({})", hex_lower(&key));
    }
    match address {
        Some(address) => format!("addr({address})"),
        None => format!("raw({})", hex_lower(script)),
    }
}

fn is_descriptor_key(key: &[u8]) -> bool {
    matches!((key.first(), key.len()), (Some(2 | 3), 33) | (Some(4), 65))
}

fn with_checksum(mut descriptor: String) -> String {
    let mut checksum = 1;
    for chunk in descriptor.as_bytes().chunks(3) {
        let mut group = 0;
        for symbol in chunk {
            let position = DESCRIPTOR_CHARSET
                .iter()
                .position(|byte| byte == symbol)
                .and_then(|position| u64::try_from(position).ok())
                .expect("a descriptor uses only the descriptor characters");
            checksum = checksum_step(checksum, position % 32);
            group = group * 3 + position / 32;
        }
        checksum = checksum_step(checksum, group);
    }
    for _ in 0..DESCRIPTOR_CHECKSUM_LENGTH {
        checksum = checksum_step(checksum, 0);
    }
    checksum ^= 1;
    descriptor.push('#');
    for index in (0..DESCRIPTOR_CHECKSUM_LENGTH).rev() {
        let [value, ..] = ((checksum >> (5 * index)) & 0x1f).to_le_bytes();
        descriptor.push(char::from(
            crate::address::BECH32_CHARSET[usize::from(value)],
        ));
    }
    descriptor
}

fn checksum_step(checksum: u64, value: u64) -> u64 {
    assert!(value < 32);
    let top = checksum >> 35;
    let shifted = ((checksum & 0x07_ffff_ffff) << 5) + value;
    [
        0xf5_dee5_1989,
        0xa9_fdca_3312,
        0x1b_ab10_e32d,
        0x37_06b1_677a,
        0x64_4d62_6ffd,
    ]
    .into_iter()
    .enumerate()
    .filter(|(bit, _)| (top >> bit) & 1 == 1)
    .fold(shifted, |next, (_, generator)| next ^ generator)
}

#[cfg(test)]
mod tests {
    fn hex_of(json: &str) -> Vec<u8> {
        let (_, rest) = json.split_once("\"hex\":\"").unwrap();
        crate::fixtures::hex(rest.split_once('"').unwrap().0)
    }

    #[test]
    fn script_pubkeys_have_the_json_of_bitcoin_core() {
        for (network, expected) in crate::fixtures::script_text::SCRIPT_PUBKEYS {
            let json = super::script_pubkey_json(&hex_of(expected), network).to_json();
            assert_eq!(json, expected);
        }
    }

    #[test]
    fn script_sigs_name_the_sighash_type_of_each_signature() {
        for expected in crate::fixtures::script_text::SCRIPT_SIGS {
            assert_eq!(
                super::script_sig_json(&hex_of(expected)).to_json(),
                expected
            );
        }
        let signature = hex_of(crate::fixtures::script_text::SCRIPT_SIGS[2]);
        for (length, suffix) in [(10_000, "[ALL]\""), (10_001, "01\"")] {
            let mut script = vec![0x51; length - signature.len()];
            script.extend(&signature);
            let json = super::script_sig_json(&script).to_json();
            let (asm, _) = json.split_once(",\"hex\"").unwrap();
            assert!(asm.ends_with(suffix), "{length}");
        }
    }
}
