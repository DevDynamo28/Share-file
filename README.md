# File Share Server

Share files from any folder through your web browser. No setup, no dependencies.

## Features

- 📁 **Share files** - Browse and download files from any folder
- ⬇️ **Direct downloads** - Files download with one click
- 🗑️ **Delete files** - Remove files through the web interface
- 🔒 **Password protection** - Optional security
- 📱 **QR codes** - Scan to access from your phone

## Quick Start

```bash
# Run the server
python share.py

# You'll see:
# 📁 File Share Server v2.0.0
#    ./shared (2 files)
#
# → http://localhost:8000
#
# Press CTRL+C to stop
```

Open the URL in your browser and start downloading files!

## Common Options

```bash
# Share a different folder
python share.py -d ~/Downloads

# Use a different port
python share.py -p 9000

# Protect with password
python share.py --password mypassword

# Show QR code for mobile access
python share.py --qr

# Only allow access from this computer
python share.py -b 127.0.0.1
```

## Share Over the Internet

Want to access from anywhere? Use a tunnel service:

**Option 1: VS Code Port Forwarding** (easiest if using VS Code)
```bash
# 1. Start server: python share.py
# 2. Open PORTS tab in VS Code
# 3. Right-click port 8000 → Port Visibility → Public
# 4. Copy the forwarded URL
# 5. Restart: python share.py --public-url <your-url> --qr
```

**Option 2: ngrok** (most popular)
```bash
# Start tunnel
ngrok http 8000

# Copy the URL and restart server
python share.py --public-url https://abc123.ngrok.io --qr
```

**Option 3: Cloudflare**
```bash
# Start tunnel
cloudflared tunnel --url http://localhost:8000

# Copy the URL and restart server
python share.py --public-url <cloudflare-url> --qr
```

## Requirements

Python 3.7+ (that's it!)

Optional: `pip install qrcode[pil]` for better QR codes

## All Options

```
-d, --directory    Folder to share (default: ./shared)
-p, --port        Port number (default: 8000)
-b, --bind        IP address (default: 0.0.0.0)
--password        Enable password protection
--qr              Show QR code
--public-url      Tunnel URL (for ngrok/cloudflare/VS Code)
--version         Show version
--no-color        Disable colors
```

## Troubleshooting

**Port already in use?**
```bash
python share.py -p 9000
```

**Can't access from other devices?**
```bash
python share.py -b 0.0.0.0
# Also check firewall settings
```

**Better QR codes?**
```bash
pip install qrcode[pil]
```

## Security Tips

- Press CTRL+C to stop the server when done
- Use `--password` when sharing over the internet
- Don't share sensitive files without password protection

## License

MIT License
