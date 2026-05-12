# Shamir’s Secret Sharing (Python)

## Overview

Educational implementation of **Shamir’s Secret Sharing (SSS)**: split a numeric secret into *n* shares such that any *k* shares (threshold) reconstruct the secret, while fewer than *k* shares reveal no information in the ideal model. Uses finite-field style arithmetic with a large prime.

## Technologies

Python 3 · NumPy

## Features

- `share_secret(secret, num_shares, threshold)` — generate shares  
- `reconstruct_secret(shares)` — recover secret from any *k* valid shares  
- Polynomial generation, evaluation, and **Lagrange interpolation** for reconstruction  
- Documented security notes (prime modulus, share format)  

## How to run

```bash
pip install -r requirements.txt
```

Use the API from Python (example):

```python
from shamir_secret_sharing import ShamirSecretSharing

shamir = ShamirSecretSharing()
secret = 12345
shares = shamir.share_secret(secret, num_shares=5, threshold=3)
reconstructed = shamir.reconstruct_secret(shares[:3])
```

## Learning outcomes

- Understood **threshold cryptography** and **information-theoretic** ideas behind secret sharing  
- Implemented **field arithmetic** and interpolation with care for edge cases  
- Practiced explaining **threat model** and limitations (integer secrets, modulus size, production vs. learning code)  
