# Project 05 — File Metadata Scraper

## What I Built

A command-line metadata extraction tool in Python. It inspects image
(JPEG/PNG) and PDF files, pulling out EXIF data, GPS coordinates, PDF document
properties, and file hashes — the kind of forensic detail investigators use to
learn where a file came from.

## How It Works

```bash
python scraper.py photo.jpg
python scraper.py document.pdf
python scraper.py --no-hashes image.png
python scraper.py --no-banner photo.jpeg
```

Example output:

```
Detected file type: jpeg

--- Basic File Info ---
  File name: photo.jpg
  File size: 284718 bytes (278.0 KB)
  Created:   Wed Sep  2 12:00:00 2026
  Modified:  Wed Sep  2 12:00:00 2026

--- File Hashes ---
  MD5:    d41d8cd98f00b204e9800998ecf8427e
  SHA256: e3b0c44298fc1c149afbf4c8996fb924...

--- EXIF Metadata ---
  Make: Apple
  Model: iPhone 12

--- GPS Location ---
  Latitude:  37.7749
  Longitude: -122.4194
  Google Maps: https://maps.google.com/?q=37.7749,-122.4194
```

## Features

**File Type Detection** — Identifies JPEG, PNG, and PDF by inspecting magic
bytes in the file header, not the extension.

**Basic File Info** — Reports file name, size, and creation/modification
timestamps.

**File Hashing** — Computes MD5 and SHA-256 digests for integrity checks
(skippable with `--no-hashes`).

**EXIF Extraction** — Reads embedded EXIF tags from images (camera make/model,
timestamps, settings) using Pillow.

**GPS Geolocation** — Converts embedded GPS EXIF coordinates to decimal
degrees and builds a Google Maps link — revealing where a photo was taken.

**PDF Metadata** — Extracts document properties (author, creator, producer,
dates) from PDFs with PyPDF2.

## Requirements

```bash
pip install Pillow PyPDF2
```

## Usage

```bash
python scraper.py <FILE> [--no-hashes] [--no-banner]
```

| Flag | Description |
|------|-------------|
| `--no-hashes` | Skip MD5/SHA-256 hash computation |
| `--no-banner` | Suppress the ASCII banner |

## Project Structure

```
05_metadata_scraper/
├── scraper.py       # The metadata extractor
├── images.jpeg      # Sample image
├── allison_pugh.png # Sample image
└── README.md        # This file
```
