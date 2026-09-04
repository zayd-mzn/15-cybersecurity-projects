import os
import argparse
import hashlib
import time as time_module
from PIL import Image
from PIL.ExifTags import TAGS
from PyPDF2 import PdfReader

BANNER = r"""
  __  __ _____ _____  _    ____    _    
 |  \/  | ____|_   _|/ \  |  _ \  / \   
 | |\/| |  _|   | | / _ \ | | |  / _ \  
 | |  | | |___  | |/ ___ \| |_/ / ___ \ 
 |_|  |_|_____| |_/_/   \_\____/_/   \_\
        SCRAPER  —  file metadata tool
"""


def print_banner():
    print(BANNER)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="scraper",
        description="Extract metadata from image (JPEG/PNG) and PDF files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python scraper.py photo.jpg
  python scraper.py document.pdf
  python scraper.py --no-hashes image.png
  python scraper.py --no-banner photo.jpeg
        """,
    )
    parser.add_argument(
        "file",
        metavar="FILE",
        help="path to the file to inspect",
    )
    parser.add_argument(
        "--no-hashes",
        action="store_true",
        help="skip MD5/SHA256 hash computation",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="suppress the banner",
    )
    return parser


def show_file_info(file_path, show_hashes=True):
    file_size = os.path.getsize(file_path)
    created = os.path.getctime(file_path)
    modified = os.path.getmtime(file_path)

    print(f"\n--- Basic File Info ---")
    print(f"  File name: {os.path.basename(file_path)}")
    print(f"  File size: {file_size} bytes ({file_size / 1024:.1f} KB)")
    print(f"  Created:   {time_module.ctime(created)}")
    print(f"  Modified:  {time_module.ctime(modified)}")

    if show_hashes:
        with open(file_path, "rb") as f:
            data = f.read()
            md5 = hashlib.md5(data).hexdigest()
            sha256 = hashlib.sha256(data).hexdigest()

        print(f"\n--- File Hashes ---")
        print(f"  MD5:    {md5}")
        print(f"  SHA256: {sha256}")


def extract_image_metadata(file_path):
    image = Image.open(file_path)
    exif_data = image.getexif()

    if exif_data is None:
        print("\n  No EXIF metadata found")
        return

    print(f"\n--- EXIF Metadata ---")
    for tag_id, value in exif_data.items():
        tag_name = TAGS.get(tag_id, tag_id)
        print(f"  {tag_name}: {value}")

    coords = get_gps_coordinates(exif_data)
    if coords:
        print(f"\n--- GPS Location ---")
        print(f"  Latitude:  {coords[0]}")
        print(f"  Longitude: {coords[1]}")
        print(f"  Google Maps: https://maps.google.com/?q={coords[0]},{coords[1]}")


def get_gps_coordinates(exif_data):
    gps_info = exif_data.get(34853)  # 34853 is the EXIF GPSInfo tag id
    if not gps_info:
        return None

    # convert a (degrees, minutes, seconds) tuple to a signed decimal degree
    def convert_to_decimal(coords, ref):
        degrees = coords[0]
        minutes = coords[1]
        seconds = coords[2]
        decimal = degrees + minutes / 60 + seconds / 3600
        if ref in ["S", "W"]:
            decimal = -decimal  # southern/western hemispheres are negative
        return decimal

    try:
        # GPS sub-tags: 1/3 hold the N/S/E/W refs, 2/4 hold the DMS values
        lat = convert_to_decimal(gps_info[2], gps_info[1])
        lon = convert_to_decimal(gps_info[4], gps_info[3])
        return lat, lon
    except Exception:
        return None


def extract_pdf_metadata(file_path):
    reader = PdfReader(file_path)
    metadata = reader.metadata

    if metadata is None:
        print("\n  No metadata found")
        return

    print(f"\n--- PDF Metadata ---")
    for key, value in metadata.items():
        print(f"  {key}: {value}")


def detect_file_type(file_path):
    with open(file_path, "rb") as f:
        header = f.read(8)
    # identify the format by its magic bytes rather than the file extension
    if header[:3] == b"\xff\xd8\xff":
        return "jpeg"
    elif header[:4] == b"\x89PNG":
        return "png"
    elif header[:4] == b"%PDF":
        return "pdf"
    return "unknown"


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.no_banner:
        print_banner()

    file_path = args.file

    if not os.path.exists(file_path):
        parser.error(f"file not found: {file_path}")

    file_type = detect_file_type(file_path)
    print(f"Detected file type: {file_type}")

    show_file_info(file_path, show_hashes=not args.no_hashes)

    if file_type in ["jpeg", "png"]:
        extract_image_metadata(file_path)
    elif file_type == "pdf":
        extract_pdf_metadata(file_path)
    else:
        print("\n  Unsupported file type — only JPEG, PNG, and PDF are supported.")


if __name__ == "__main__":
    main()
