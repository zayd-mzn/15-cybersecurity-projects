import string

ALPHABET = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"  # base64 index table
HEX_CHARS = "0123456789ABCDEF"


def caesar(word):
    shift = int(input("  \u2192 Enter the shift key (a number): "))
    decoded = ""
    for letter in word:
        if letter.isupper():
            # reverse the encode shift, wrapping via mod 26
            decoded += chr((ord(letter) - ord("A") - shift) % 26 + ord("A"))
        elif letter.islower():
            decoded += chr((ord(letter) - ord("a") - shift) % 26 + ord("a"))
        else:
            decoded += letter  # leave non-letters unchanged
    return decoded


def base64(word):
    binary_string = ""
    decoded = ""
    word = word.rstrip("=")  # drop padding before decoding
    for char in word:
        dec = ALPHABET.index(char)
        b = bin(dec)[2:]
        while len(b) < 6:
            b = "0" + b  # each base64 char represents 6 bits
        binary_string += b
    i = 0
    # regroup the bit stream into 8-bit bytes; trailing partial group is padding
    while i + 8 <= len(binary_string):
        chunk = binary_string[i : i + 8]
        dec = int(chunk, 2)
        decoded += chr(dec)
        i += 8
    return decoded


def hex(word):
    decoded = ""
    # each pair of hex digits is one byte
    for i in range(0, len(word), 2):
        d1 = HEX_CHARS.find(word[i])
        d2 = HEX_CHARS.find(word[i + 1])

        char_cd = (d1 * 16) + d2
        decoded += chr(char_cd)
    return decoded


# build the 26x26 Vigenere square where each row is the alphabet shifted by its index
def vigenere_table():
    ALPHABET = string.ascii_uppercase
    table = [[ALPHABET[(i + j) % 26] for i in range(26)] for j in range(26)]
    return table


def vigenere(ciphertext, key):
    table = vigenere_table()
    alphabet = string.ascii_uppercase
    key = key.upper()

    decoded = []
    key_idx = 0

    for char in ciphertext:
        if char.upper() in alphabet:
            # the key letter selects the row; find the cipher char in it to recover the column
            row_idx = alphabet.index(key[key_idx % len(key)])
            row = table[row_idx]

            col_idx = row.index(char.upper())

            plain_char = alphabet[col_idx]

            decoded.append(plain_char if char.isupper() else plain_char.lower())
            key_idx += 1  # only advance the key on alphabetic characters
        else:
            decoded.append(char)

    return "".join(decoded)


BANNER = r"""
 ____  _____ ____ ___  ____  _____ ____
|  _ \| ____/ ___/ _ \|  _ \| ____|  _ \
| | | |  _|| |  | | | | | | |  _| | |_) |
| |_| | |__| |__| |_| | |_| | |___|  _ <
|____/|_____\____\___/|____/|_____|_| \_\
"""


def main():
    print(BANNER)
    print("  Turn secret code back into text.\n")

    word = input("  \u2192 Enter the text you want to decode: ")
    choice = int(
        input(f"""
  How was "{word}" encoded?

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
        key = input("  \u2192 Enter the passphrase: ")
        print("  Result:", vigenere(word, key))
    else:
        print("  Invalid option. Please pick 1-4.")
    print("  " + "-" * 40)


if __name__ == "__main__":
    main()
