# Secure Messenger (Double Ratchet with Key Escrow)

This is a Python implementation of a secure messaging client that utilizes advanced cryptographic primitives to ensure message confidentiality and integrity. The project was developed for educational purposes (as part of a Cryptography and Cryptanalysis laboratory exercise at FER).

## Features

The application implements **end-to-end encryption** using a variant of the **Double Ratchet Algorithm** (famously used in the Signal Protocol). A key feature of this specific implementation is the addition of a "Key Escrow" mechanism (a so-called "government backdoor"), which allows a third party to decrypt messages if they possess the corresponding private key, simulating regulatory requirements for communication interception.

## Algorithms and Protocols Used

The project relies on the `cryptography` library and employs the following algorithms:

1.  **Double Ratchet Algorithm**:
    *   Combines **Diffie-Hellman ratchet** and **Symmetric-key ratchet** to provide cryptographic properties such as *Forward Secrecy* (compromise of current keys does not reveal past messages) and *Post-Compromise Security* (system recovers after key compromise).
    *   Handles "skipped" messages (out-of-order messages).

2.  **Elliptic Curve Cryptography (ECC)**:
    *   **ECDH (Elliptic Curve Diffie-Hellman)**: Used for key agreement.
    *   Curve: **SECP384R1** (NIST P-384).

3.  **Symmetric Encryption**:
    *   **AES-GCM (Advanced Encryption Standard - Galois/Counter Mode)**: Used for encrypting message content and encrypting keys within the header. Ensures both confidentiality and authentication (AEAD).

4.  **Key Derivation (KDF)**:
    *   **HKDF (HMAC-based Key Derivation Function)**: Used to derive *root*, *chain*, and *message* keys from shared secrets.
    *   **HMAC-SHA256**: Underlying hash for HKDF and for generating authentication tags.

5.  **Simulated Backdoor (Key Escrow)**:
    *   Implemented using a principle similar to **ECIES (Elliptic Curve Integrated Encryption Scheme)**.
    *   Each message contains a header with the *message key* encrypted with the "government's" public key (using an ElGamal-like principle adapted for AES-GCM), allowing the key to be reconstructed and the message read by anyone holding the government's private key.

## Code Structure

*   `messenger.py`: Main client logic, Double Ratchet protocol implementation, `Connection` and `Header` classes, and "government" decryption functions.
*   `test-messenger.py`: A collection of unit tests. It verifies various scenarios including message exchange, government decryption, replay attack protection, and handling of out-of-order messages.
