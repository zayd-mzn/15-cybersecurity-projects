import re
import string

ALPHABET = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"  # base64 index table
HEX_CHARS = "0123456789ABCDEF"


def caesar(word):
    shift = int(input("  \u2192 Enter the shift key (a number): "))
    encoded = ""
    for letter in word:
        if letter.isupper():
            # shift within A-Z, wrapping via mod 26
            encoded += chr((ord(letter) - ord("A") + shift) % 26 + ord("A"))
        elif letter.islower():
            encoded += chr((ord(letter) - ord("a") + shift) % 26 + ord("a"))
        else:
            encoded += letter  # leave non-letters unchanged
    return encoded


def base64(word):
    bits = ""
    for char in word:
        b = bin(ord(char))[2:]
        while len(b) < 8:
            b = "0" + b  # pad each byte to 8 bits
        bits += b
    while len(bits) % 6 != 0:
        bits += "0"  # pad total bits to a multiple of 6

    encoded = ""
    i = 0
    while i < len(bits):
        chunk = bits[i : i + 6]  # map each 6-bit group to a base64 char
        dec = int(chunk, 2)
        encoded += ALPHABET[dec]
        i += 6

    while len(encoded) % 4 != 0:
        encoded += "="  # pad output length to a multiple of 4
    return encoded


def hex(word):
    encoded = ""
    for char in word:
        number = ord(char)
        char_hex = ""
        # build the hex digits for this byte from least to most significant
        while number > 0:
            remainder = number % 16
            char_hex = HEX_CHARS[remainder] + char_hex
            number = number // 16

        encoded += char_hex.zfill(2)  # ensure two hex digits per byte
    return encoded


# build the 26x26 Vigenere square where each row is the alphabet shifted by its index
def vigenere_table():
    ALPHABET = string.ascii_uppercase
    table = [[ALPHABET[(i + j) % 26] for i in range(26)] for j in range(26)]
    return table


def vigenere(word):
    key = input("  \u2192 Enter the passphrase: ")
    table = vigenere_table()
    alphabet = string.ascii_uppercase
    key = key.upper()
    encoded = []
    key_idx = 0

    for char in word:
        if char.upper() in alphabet:
            row = alphabet.index(key[key_idx % len(key)])
            column = alphabet.index(char.upper())

            cipher_char = table[row][column]

            encoded.append(cipher_char if char.isupper() else cipher_char.lower())
            key_idx += 1
        else:
            encoded.append(char)

    return "".join(encoded)


BANNER = r"""
 _____ _   _  ____ ___  ____  _____ ____
| ____| \ | |/ ___/ _ \|  _ \| ____|  _ \
|  _| |  \| | |  | | | | | | |  _| | |_) |
| |___| |\  | |__| |_| | |_| | |___|  _ <
|_____|_| \_|\____\___/|____/|_____|_| \_\
"""


def main():
    print(BANNER)
    print("  Turn your text into secret code.\n")

    word = input("  \u2192 Enter the text you want to encode: ")
    choice = int(
        input(f"""
  How should I encode "{word}"?

    [1] Caesar cipher
    [2] Base64
    [3] Hex
    [4] Vigenere

  \u2192 Pick an option (1-4): """)
    )

    print("\n  " + "-" * 40)
    if choice == 1:
        print("  Result:", caesar(word))
    elif choice == 2:
        print("  Result:", base64(word))
    elif choice == 3:
        print("  Result:", hex(word))
    elif choice == 4:
        print("  Result:", vigenere(word))
    else:
        print("  Invalid option. Please pick 1-4.")
    print("  " + "-" * 40)


if __name__ == "__main__":
    main()
