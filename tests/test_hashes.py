from hashcracker.hashes import apply_salt, compute_hex, detect_type, verify_slow

# Known vectors
PWD = "password"
VECTORS = {
    "md5": "5f4dcc3b5aa765d61d8327deb882cf99",
    "sha1": "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
    "sha256": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
    "sha512": (
        "b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86"
    ),
    "ntlm": "8846f7eaee8fb117ad06bdd830b7586c",
}


def test_known_vectors():
    for algo, expected in VECTORS.items():
        assert compute_hex(algo, PWD).lower() == expected


def test_detect_type():
    assert detect_type(VECTORS["md5"]) == "md5"
    assert detect_type(VECTORS["sha1"]) == "sha1"
    assert detect_type(VECTORS["sha256"]) == "sha256"
    assert detect_type(VECTORS["sha512"]) == "sha512"
    assert detect_type(VECTORS["ntlm"]) == "md5"  # ambiguous; defaults to md5
    assert detect_type(VECTORS["ntlm"], prefer_ntlm=True) == "ntlm"
    assert detect_type("$2b$12$abc.") == "bcrypt"
    assert detect_type("sha256:10000:abcd:deadbeef") == "pbkdf2"


def test_apply_salt_default():
    assert apply_salt("pw", "salt", "{salt}{pw}") == "saltpw"
    assert apply_salt("pw", "salt", "{pw}{salt}") == "pwsalt"
    assert apply_salt("pw", "salt", "{salt}:{pw}") == "salt:pw"
    assert apply_salt("pw", None, "{salt}{pw}") == "pw"


def test_md5_salted_matches():
    # md5("salt" + "password") — compute externally to compare.
    import hashlib
    salted = apply_salt("password", "salt", "{salt}{pw}")
    assert compute_hex("md5", salted) == hashlib.md5(b"saltpassword").hexdigest()


def test_verify_pbkdf2_round_trip():
    import hashlib
    salt_hex = "abcd1234"
    iterations = 1000
    dk = hashlib.pbkdf2_hmac("sha256", b"hello", bytes.fromhex(salt_hex), iterations)
    target = f"sha256:{iterations}:{salt_hex}:{dk.hex()}"
    assert verify_slow("pbkdf2", "hello", target) is True
    assert verify_slow("pbkdf2", "nope", target) is False
