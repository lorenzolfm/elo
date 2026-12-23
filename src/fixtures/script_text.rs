use crate::chainparams::Network;

pub(crate) const SCRIPT_PUBKEYS: [(Network, &str); 62] = [
    (
        Network::Mainnet,
        r##"{"asm":"","desc":"raw()#58lrscpx","hex":"","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"1","desc":"raw(51)#8lvh9jxk","hex":"51","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_DROP 1","desc":"raw(7551)#udtt52c3","hex":"7551","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 OP_CHECKSIG","desc":"pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#gn28ywm7","hex":"210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac","type":"pubkey"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8 OP_CHECKSIG","desc":"pk(0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)#fsjyjr2x","hex":"410479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8ac","type":"pubkey"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"0679be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8 OP_CHECKSIG","desc":"raw(410679be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8ac)#qhj9gd8d","hex":"410679be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8ac","type":"pubkey"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"0579be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 OP_CHECKSIG","desc":"raw(210579be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac)#zps6ayhq","hex":"210579be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"03be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 OP_CHECKSIG","desc":"raw(2003be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac)#3egug6rr","hex":"2003be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_DUP OP_HASH160 abababababababababababababababababababab OP_EQUALVERIFY OP_CHECKSIG","desc":"addr(1GeiCghwCEqjGS3hDZ1g1SM95h6FCMMzv7)#6tg3v3c4","hex":"76a914abababababababababababababababababababab88ac","address":"1GeiCghwCEqjGS3hDZ1g1SM95h6FCMMzv7","type":"pubkeyhash"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_DUP OP_HASH160 0000000000000000000000000000000000000000 OP_EQUALVERIFY OP_CHECKSIG","desc":"addr(1111111111111111111114oLvT2)#ula7cdg0","hex":"76a914000000000000000000000000000000000000000088ac","address":"1111111111111111111114oLvT2","type":"pubkeyhash"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_DUP OP_HASH160 abababababababababababababababababababab OP_EQUALVERIFY OP_CHECKSIGVERIFY","desc":"raw(76a914abababababababababababababababababababab88ad)#t2lgqeny","hex":"76a914abababababababababababababababababababab88ad","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_DUP OP_HASH160 abababababababababababababababababababab OP_CODESEPARATOR OP_EQUALVERIFY OP_CHECKSIG","desc":"raw(76a914ababababababababababababababababababababab88ac)#juuppnd5","hex":"76a914ababababababababababababababababababababab88ac","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_HASH160 abababababababababababababababababababab OP_EQUAL","desc":"addr(3HLj8ECNk9A7Mbk8LegGS4i5EDNxfdCDn4)#yrdvtsrh","hex":"a914abababababababababababababababababababab87","address":"3HLj8ECNk9A7Mbk8LegGS4i5EDNxfdCDn4","type":"scripthash"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_HASH160 abababababababababababababababababababab OP_CODESEPARATOR OP_EQUAL","desc":"raw(a914ababababababababababababababababababababab87)#qmfn0y9l","hex":"a914ababababababababababababababababababababab87","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_DUP OP_HASH160 [error]","desc":"raw(76a9148888ac)#75y3c337","hex":"76a9148888ac","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"0 abababababababababababababababababababab","desc":"addr(bc1q4w46h2at4w46h2at4w46h2at4w46h2at25y74s)#trztgygm","hex":"0014abababababababababababababababababababab","address":"bc1q4w46h2at4w46h2at4w46h2at4w46h2at25y74s","type":"witness_v0_keyhash"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"0 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","desc":"addr(bc1qlllllllllllllllllllllllllllllllllllllllllllllllllllsffrpzs)#funlvfad","hex":"0020ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","address":"bc1qlllllllllllllllllllllllllllllllllllllllllllllllllllsffrpzs","type":"witness_v0_scripthash"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"0 ababababababababababababababababababababab","desc":"raw(0015ababababababababababababababababababababab)#8cunkmx7","hex":"0015ababababababababababababababababababababab","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"1 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","desc":"rawtr(79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#xsjqcczm","hex":"512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","address":"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0","type":"witness_v1_taproot"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"1 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","desc":"addr(bc1plllllllllllllllllllllllllllllllllllllllllllllllllllsr7rg6v)#ku4nnjrw","hex":"5120ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","address":"bc1plllllllllllllllllllllllllllllllllllllllllllllllllllsr7rg6v","type":"witness_v1_taproot"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"2 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","desc":"addr(bc1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq2tdauy)#evhnf5un","hex":"522079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","address":"bc1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq2tdauy","type":"witness_unknown"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"16 abababababababababababababababababababababababababababababababababababababababab","desc":"addr(bc1s4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2atzmgz6n)#lj3gkk8z","hex":"6028abababababababababababababababababababababababababababababababababababababababab","address":"bc1s4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2atzmgz6n","type":"witness_unknown"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"1 29518","desc":"addr(bc1pfeessrawgf)#d6x2lh3c","hex":"51024e73","address":"bc1pfeessrawgf","type":"anchor"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"1 513","desc":"addr(bc1pqypq8d3x5d)#csj0euk4","hex":"51020102","address":"bc1pqypq8d3x5d","type":"witness_unknown"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"1 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 2 OP_CHECKMULTISIG","desc":"multi(1,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#58qsylcr","hex":"51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798210379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179852ae","type":"multisig"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"2 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 3 OP_CHECKMULTISIG","desc":"multi(2,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#7fnym7uc","hex":"52210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798410479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179853ae","type":"multisig"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"1 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 0679be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8 2 OP_CHECKMULTISIG","desc":"raw(51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798410679be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b852ae)#t0p7j0vz","hex":"51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798410679be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b852ae","type":"multisig"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"2 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 1 OP_CHECKMULTISIG","desc":"raw(52210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179851ae)#5ltdfpgv","hex":"52210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179851ae","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"1 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 2 OP_CHECKMULTISIG","desc":"raw(51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179852ae)#5phmyqrl","hex":"51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179852ae","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"1 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 1 1 OP_CHECKMULTISIG","desc":"raw(51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817985151ae)#jp4axkkm","hex":"51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817985151ae","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"0 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 1 OP_CHECKMULTISIG","desc":"raw(00210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179851ae)#2gu2ykxx","hex":"00210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179851ae","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_RETURN","desc":"raw(6a)#4mhr9ur5","hex":"6a","type":"nulldata"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_RETURN 560950373","desc":"raw(6a04656c6f21)#4kvsxpcn","hex":"6a04656c6f21","type":"nulldata"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"OP_RETURN [error]","desc":"raw(6a0a656c)#s5n505ty","hex":"6a0a656c","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"[error]","desc":"raw(4c05aabb)#gr83zgsj","hex":"4c05aabb","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"1 2 -1 0 0 -2147483519 0102030405 0 -32512","desc":"raw(0101010201810200800400000080047fffffff05010203040501800200ff)#zs6k7w0h","hex":"0101010201810200800400000080047fffffff05010203040501800200ff","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","desc":"raw(4c50cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd)#0tpmnnzf","hex":"4c50cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"300602010102010101","desc":"raw(09300602010102010101)#9cel3cym","hex":"09300602010102010101","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"-1 OP_RESERVED 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 OP_NOP OP_VER OP_IF OP_NOTIF OP_VERIF OP_VERNOTIF OP_ELSE OP_ENDIF OP_VERIFY OP_RETURN OP_TOALTSTACK OP_FROMALTSTACK OP_2DROP OP_2DUP OP_3DUP OP_2OVER OP_2ROT OP_2SWAP OP_IFDUP OP_DEPTH OP_DROP OP_DUP OP_NIP OP_OVER OP_PICK OP_ROLL OP_ROT OP_SWAP OP_TUCK OP_CAT OP_SUBSTR OP_LEFT OP_RIGHT OP_SIZE OP_INVERT OP_AND OP_OR OP_XOR OP_EQUAL OP_EQUALVERIFY OP_RESERVED1 OP_RESERVED2 OP_1ADD OP_1SUB OP_2MUL OP_2DIV OP_NEGATE OP_ABS OP_NOT OP_0NOTEQUAL OP_ADD OP_SUB OP_MUL OP_DIV OP_MOD OP_LSHIFT OP_RSHIFT OP_BOOLAND OP_BOOLOR OP_NUMEQUAL OP_NUMEQUALVERIFY OP_NUMNOTEQUAL OP_LESSTHAN OP_GREATERTHAN OP_LESSTHANOREQUAL OP_GREATERTHANOREQUAL OP_MIN OP_MAX OP_WITHIN OP_RIPEMD160 OP_SHA1 OP_SHA256 OP_HASH160 OP_HASH256 OP_CODESEPARATOR OP_CHECKSIG OP_CHECKSIGVERIFY OP_CHECKMULTISIG OP_CHECKMULTISIGVERIFY OP_NOP1 OP_CHECKLOCKTIMEVERIFY OP_CHECKSEQUENCEVERIFY OP_NOP4 OP_NOP5 OP_NOP6 OP_NOP7 OP_NOP8 OP_NOP9 OP_NOP10 OP_CHECKSIGADD OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_UNKNOWN OP_INVALIDOPCODE","desc":"raw(4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff)#csn4pdm2","hex":"4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff","type":"nonstandard"}"##,
    ),
    (
        Network::Mainnet,
        r##"{"asm":"7 8 [error]","desc":"raw(4d0100074e01000000084e010000)#xumhyxqt","hex":"4d0100074e01000000084e010000","type":"nonstandard"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"OP_DUP OP_HASH160 abababababababababababababababababababab OP_EQUALVERIFY OP_CHECKSIG","desc":"addr(mwAfVjnv1GGz3YXJw7z3qMZTwggx52Hbh7)#djpgye4u","hex":"76a914abababababababababababababababababababab88ac","address":"mwAfVjnv1GGz3YXJw7z3qMZTwggx52Hbh7","type":"pubkeyhash"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"OP_DUP OP_HASH160 0000000000000000000000000000000000000000 OP_EQUALVERIFY OP_CHECKSIG","desc":"addr(mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8)#ydtjlapp","hex":"76a914000000000000000000000000000000000000000088ac","address":"mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8","type":"pubkeyhash"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"OP_HASH160 abababababababababababababababababababab OP_EQUAL","desc":"addr(2N8twBy8QMbfTZPNg1nJ941hLSZb8VBPn48)#9ugen6u2","hex":"a914abababababababababababababababababababab87","address":"2N8twBy8QMbfTZPNg1nJ941hLSZb8VBPn48","type":"scripthash"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"0 abababababababababababababababababababab","desc":"addr(tb1q4w46h2at4w46h2at4w46h2at4w46h2atqjldwr)#44mkv4ze","hex":"0014abababababababababababababababababababab","address":"tb1q4w46h2at4w46h2at4w46h2at4w46h2atqjldwr","type":"witness_v0_keyhash"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"0 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","desc":"addr(tb1qllllllllllllllllllllllllllllllllllllllllllllllllllls7p4wcl)#frp0d234","hex":"0020ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","address":"tb1qllllllllllllllllllllllllllllllllllllllllllllllllllls7p4wcl","type":"witness_v0_scripthash"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"1 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","desc":"rawtr(79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#xsjqcczm","hex":"512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","address":"tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47zagq","type":"witness_v1_taproot"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"1 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","desc":"addr(tb1pllllllllllllllllllllllllllllllllllllllllllllllllllls5k48qr)#wvs20xwy","hex":"5120ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","address":"tb1pllllllllllllllllllllllllllllllllllllllllllllllllllls5k48qr","type":"witness_v1_taproot"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"2 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","desc":"addr(tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqarmjxt)#rxa35ghg","hex":"522079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","address":"tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqarmjxt","type":"witness_unknown"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"16 abababababababababababababababababababababababababababababababababababababababab","desc":"addr(tb1s4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at0pd8jm)#p5ae2qg3","hex":"6028abababababababababababababababababababababababababababababababababababababababab","address":"tb1s4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at0pd8jm","type":"witness_unknown"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"1 29518","desc":"addr(tb1pfees9rn5nz)#8njps4hg","hex":"51024e73","address":"tb1pfees9rn5nz","type":"anchor"}"##,
    ),
    (
        Network::Testnet4,
        r##"{"asm":"1 513","desc":"addr(tb1pqypqjdlu0x)#zuaxamqw","hex":"51020102","address":"tb1pqypqjdlu0x","type":"witness_unknown"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"OP_DUP OP_HASH160 abababababababababababababababababababab OP_EQUALVERIFY OP_CHECKSIG","desc":"addr(mwAfVjnv1GGz3YXJw7z3qMZTwggx52Hbh7)#djpgye4u","hex":"76a914abababababababababababababababababababab88ac","address":"mwAfVjnv1GGz3YXJw7z3qMZTwggx52Hbh7","type":"pubkeyhash"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"OP_DUP OP_HASH160 0000000000000000000000000000000000000000 OP_EQUALVERIFY OP_CHECKSIG","desc":"addr(mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8)#ydtjlapp","hex":"76a914000000000000000000000000000000000000000088ac","address":"mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8","type":"pubkeyhash"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"OP_HASH160 abababababababababababababababababababab OP_EQUAL","desc":"addr(2N8twBy8QMbfTZPNg1nJ941hLSZb8VBPn48)#9ugen6u2","hex":"a914abababababababababababababababababababab87","address":"2N8twBy8QMbfTZPNg1nJ941hLSZb8VBPn48","type":"scripthash"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"0 abababababababababababababababababababab","desc":"addr(bcrt1q4w46h2at4w46h2at4w46h2at4w46h2atzmxqe2)#jt0t868l","hex":"0014abababababababababababababababababababab","address":"bcrt1q4w46h2at4w46h2at4w46h2at4w46h2atzmxqe2","type":"witness_v0_keyhash"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"0 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","desc":"addr(bcrt1qlllllllllllllllllllllllllllllllllllllllllllllllllllsnclgd9)#526gxmuc","hex":"0020ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","address":"bcrt1qlllllllllllllllllllllllllllllllllllllllllllllllllllsnclgd9","type":"witness_v0_scripthash"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"1 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","desc":"rawtr(79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#xsjqcczm","hex":"512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","address":"bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6","type":"witness_v1_taproot"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"1 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","desc":"addr(bcrt1plllllllllllllllllllllllllllllllllllllllllllllllllllse0lp4e)#f6jd6wfe","hex":"5120ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","address":"bcrt1plllllllllllllllllllllllllllllllllllllllllllllllllllse0lp4e","type":"witness_v1_taproot"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"2 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","desc":"addr(bcrt1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqs635n3)#906fgunm","hex":"522079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","address":"bcrt1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqs635n3","type":"witness_unknown"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"16 abababababababababababababababababababababababababababababababababababababababab","desc":"addr(bcrt1s4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2atxtya5d)#0n7c0eqv","hex":"6028abababababababababababababababababababababababababababababababababababababababab","address":"bcrt1s4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2atxtya5d","type":"witness_unknown"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"1 29518","desc":"addr(bcrt1pfeesnyr2tx)#swxgse0y","hex":"51024e73","address":"bcrt1pfeesnyr2tx","type":"anchor"}"##,
    ),
    (
        Network::Regtest,
        r##"{"asm":"1 513","desc":"addr(bcrt1pqypqy20zhz)#gtmzqy5p","hex":"51020102","address":"bcrt1pqypqy20zhz","type":"witness_unknown"}"##,
    ),
];

pub(crate) const SCRIPT_SIGS: [&str; 15] = [
    r#"{"asm":"","hex":""}"#,
    r#"{"asm":"OP_RETURN 300602010102010101","hex":"6a09300602010102010101"}"#,
    r#"{"asm":"3006020101020101[ALL]","hex":"09300602010102010101"}"#,
    r#"{"asm":"3006020101020101[NONE]","hex":"09300602010102010102"}"#,
    r#"{"asm":"3006020101020101[SINGLE]","hex":"09300602010102010103"}"#,
    r#"{"asm":"3006020101020101[ALL|ANYONECANPAY]","hex":"09300602010102010181"}"#,
    r#"{"asm":"3006020101020101[NONE|ANYONECANPAY]","hex":"09300602010102010182"}"#,
    r#"{"asm":"3006020101020101[SINGLE|ANYONECANPAY]","hex":"09300602010102010183"}"#,
    r#"{"asm":"300602010102010100","hex":"09300602010102010100"}"#,
    r#"{"asm":"300602010102010104","hex":"09300602010102010104"}"#,
    r#"{"asm":"300602010102010180","hex":"09300602010102010180"}"#,
    r#"{"asm":"30060201010201ff01","hex":"0930060201010201ff01"}"#,
    r#"{"asm":"1","hex":"0101"}"#,
    r#"{"asm":"1 0","hex":"5100"}"#,
    r#"{"asm":"aabbccddee","hex":"05aabbccddee"}"#,
];
