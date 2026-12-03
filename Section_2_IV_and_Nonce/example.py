# The code shows a scenario in which a nonce is not reused
import nacl.secret
import nacl.utils 

# One secret key, generated once and stored securely
key = nacl.utils.random(nacl.secret.SecretBox.KEY_SIZE)
box = nacl.secret.SecretBox(key)

def encrypt(plaintext: bytes) -> bytes:
    # encrypt() generates a fresh random 24-byte nonce for every call
    # and returns nonce || ciphertext || authentication tag
    return box.encrypt(plaintext)

def decrypt(blob: bytes) -> bytes:
    # decrypt() splits off the nonce, verifies the tag, then decrypts.
    # It raises an exception if the data was tampered with.
    return box.decrypt(blob)

msg1 = encrypt(b"transfer $100 to account 1234")
msg2 = encrypt(b"transfer $100 to account 1234")

assert msg1 != msg2          # same plaintext, different ciphertext
assert decrypt(msg1) == decrypt(msg2)

