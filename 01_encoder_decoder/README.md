# Project 01 — Encoder / Decoder

## What I Built

A pair of Python command-line tools that encode and decode text using four
classic schemes: Caesar cipher, Base64, Hex, and the Vigenère cipher. Each
tool greets you with a figlet banner and a friendly menu, then transforms your
input and prints the result.

## How It Works

```bash
python encode.py   # turn text into secret code
python decode.py   # turn secret code back into text
```

Each script shows a banner, prompts for your text, and asks which scheme to
use. Some schemes ask for extra input (a shift key for Caesar, a passphrase
for Vigenère).

Example output:

```
 _____ _   _  ____ ___  ____  _____ ____
| ____| \ | |/ ___/ _ \|  _ \| ____|  _ \
|  _| |  \| | |  | | | | | | |  _| | |_) |
| |___| |\  | |__| |_| | |_| | |___|  _ <
|_____|_| \_|\____\___/|____/|_____|_| \_\

  Turn your text into secret code.

  → Enter the text you want to encode: Hello World 123

  How should I encode "Hello World 123"?

    [1] Caesar cipher
    [2] Base64
    [3] Hex
    [4] Vigenere

  → Pick an option (1-4): 2

  ----------------------------------------
  Result: SGVsbG8gV29ybGQgMTIz
  ----------------------------------------
```

## Features

**Caesar Cipher** — Shifts each letter by a chosen key, wrapping within the
26-letter alphabet and preserving case. Non-letters pass through unchanged.

**Base64** — Encodes text to standard Base64 (`A-Za-z0-9+/`) by converting to
bits and regrouping into 6-bit chunks, with `=` padding. Decoding reverses the
process and strips padding.

**Hex** — Converts each character to its two-digit hexadecimal value and back.

**Vigenère Cipher** — Uses a passphrase and a Vigenère table to shift letters,
preserving case and leaving non-letters untouched.

**Reversible** — `encode.py` and `decode.py` share matching alphabets and logic,
so every scheme round-trips cleanly.

## Requirements

- Python 3 (standard library only — `string`).
- `figlet` was used once to generate the banners; it is not needed to run the
  scripts.

## Project Structure

```
01_encoder_decoder/
├── encode.py   # Encodes text (Caesar, Base64, Hex, Vigenère)
├── decode.py   # Decodes text back to plaintext
└── README.md   # This file
```

## Notes

- These are learning implementations of classic ciphers, not secure encryption.
  Caesar and Vigenère are trivially breakable, and Base64/Hex are encodings, not
  encryption.
- To decode successfully, use the same scheme (and same key/passphrase) that was
  used to encode.
