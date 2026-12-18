# RefineID

Open-source software for electronic identification with Finnish FINEID (citizen and organizational) and Estonian eID (EstEID) cards.

RefineID provides native software for using Finnish and Estonian electronic ID cards with modern operating systems and applications.

## Platforms

- **Core** — shared Rust implementation of FINEID and EstEID card protocols and cryptographic operations
- **Android** — native Android implementation
- **Apple** — native macOS and iOS implementation
- **Java** — Java integration
- **Unix/Linux** — native implementation
- **Windows** — native smart-card middleware and Windows integration

The platform implementations share a common goal: making FINEID and EstEID cards usable without proprietary middleware.

## Supported cards

- Finnish FINEID citizen cards
- Finnish FINEID organizational cards
- Estonian eID (EstEID) cards

## What it supports

RefineID is built around standard smart-card interfaces and the capabilities of these cards, including:

- Authentication
- Electronic signatures
- Certificate discovery
- PIN management
- PACE and secure messaging
- RSA and ECDSA operations
- PC/SC smart-card readers
- Remote card use through your phone's NFC reader from a computer
