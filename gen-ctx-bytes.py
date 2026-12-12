from os import urandom

names = [
    'CONTEXT_SECRET',
    'CONTEXT_SECRET_NEXT',
    'CONTEXT_ED25519',
    'CONTEXT_ML_DSA',
    'CONTEXT_SLH_DSA',
    'CONTEXT_SLH_DSA_SK_SEED',
    'CONTEXT_SLH_DSA_SK_PRF',
    'CONTEXT_SLH_DSA_PK_SEED',
    'CONTEXT_CHAIN_SALT',
    'CONTEXT_BLOCK_KEY',
    'CONTEXT_BLOCK_NONCE',
]

template = '''pub(crate) static {}: &[u8; CONTEXT] =
    &hex!("{}");'''

for n in names:
    print(template.format(n, urandom(48).hex()))
