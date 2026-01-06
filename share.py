#!/usr/bin/env python3
"""
================================================================================
DISPOSABLE FILE SHARE SERVER
================================================================================

A minimal, high-performance, single-script file server for temporary sharing.
Feature-rich with authentication, QR codes, and more!

USAGE:
    python share.py                     # Serve ./shared on port 8000
    python share.py -d /path/to/files   # Custom directory
    python share.py -p 9000             # Custom port
    python share.py -b 127.0.0.1        # Bind to specific interface
    python share.py --password secret   # Enable password protection
    python share.py --qr                # Show QR code for easy mobile access

THEN EXPOSE VIA:
    ngrok http 8000
    cloudflared tunnel --url http://localhost:8000
    ssh -R 80:localhost:8000 serveo.net

DOWNLOAD:
    curl -O http://localhost:8000/filename.zip
    wget http://localhost:8000/filename.zip
    Browser → direct download prompt

STOP:
    CTRL+C → server dies → access gone

================================================================================
"""

__version__ = "2.0.0"
__author__ = "Share-File Contributors"
__license__ = "MIT"

import os
import sys
import argparse
import urllib.parse
import mimetypes
import base64
import hashlib
import secrets
import socket
import getpass
from http import HTTPStatus
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn

# =============================================================================
# CONFIGURATION
# =============================================================================

DEFAULT_PORT = 8000
DEFAULT_HOST = "0.0.0.0"  # All interfaces (required for tunnels)
DEFAULT_DIR = "./shared"
CHUNK_SIZE = 65536  # 64KB - optimal for streaming large files

# ANSI color codes for terminal output
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'

    @staticmethod
    def disable():
        """Disable colors on Windows or if not supported."""
        Colors.HEADER = ''
        Colors.BLUE = ''
        Colors.CYAN = ''
        Colors.GREEN = ''
        Colors.YELLOW = ''
        Colors.RED = ''
        Colors.BOLD = ''
        Colors.UNDERLINE = ''
        Colors.END = ''

# =============================================================================
# THREADED SERVER (handles concurrent downloads)
# =============================================================================

class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    """
    HTTP server that handles each request in a separate thread.
    
    Why threading over async?
    - File I/O is blocking anyway (disk reads)
    - Simpler code, easier to debug
    - Network bandwidth is the bottleneck, not concurrency model
    - Each download gets its own thread → no request blocks another
    """
    daemon_threads = True  # Threads die when main thread exits
    allow_reuse_address = True  # Faster restart after CTRL+C


# =============================================================================
# REQUEST HANDLER
# =============================================================================

class FileShareHandler(BaseHTTPRequestHandler):
    """
    Minimal HTTP handler optimized for large file downloads.

    Design principles:
    - Stream files in chunks (never load into memory)
    - Proper headers for direct browser download
    - Prevent directory traversal attacks
    - No logging to disk (ephemeral by design)
    """

    # Class-level config (set by main())
    share_directory = DEFAULT_DIR
    password_hash = None  # SHA-256 hash of password if auth enabled
    session_tokens = set()  # Active session tokens for authenticated users

    # Suppress default logging to stderr for cleaner output
    def log_message(self, format, *args):
        """Minimal logging - just show what's being accessed."""
        # Simple one-line log: IP - request
        print(f"{Colors.BLUE}{self.address_string()}{Colors.END} {args[0]}", flush=True)

    def handle(self):
        """Override handle to suppress connection errors."""
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            # Client disconnected - this is normal, don't log it
            pass

    def _check_auth(self):
        """Check if user is authenticated (if password protection is enabled)."""
        if self.password_hash is None:
            return True  # No auth required

        # Check for session cookie
        cookie_header = self.headers.get('Cookie', '')
        if cookie_header:
            cookies = dict(item.split('=', 1) for item in cookie_header.split('; ') if '=' in item)
            token = cookies.get('session')
            if token in self.session_tokens:
                return True

        return False

    def _send_login_page(self, error_message=None):
        """Send login page for authentication."""
        html = f"""<!DOCTYPE html>
<html><head>
<meta charset='utf-8'>
<title>Login - File Share</title>
<style>
body {{ font-family: monospace; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; background: #f5f5f5; }}
.login-box {{ background: white; padding: 40px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); max-width: 400px; width: 100%; }}
h1 {{ margin-top: 0; color: #333; }}
input[type="password"] {{ width: 100%; padding: 12px; margin: 10px 0 20px 0; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box; font-family: monospace; }}
button {{ width: 100%; padding: 12px; background: #0066cc; color: white; border: none; border-radius: 4px; cursor: pointer; font-weight: bold; font-family: monospace; }}
button:hover {{ background: #0052a3; }}
.error {{ color: #d32f2f; margin-bottom: 15px; padding: 10px; background: #ffebee; border-radius: 4px; }}
</style>
</head><body>
<div class="login-box">
<h1>🔒 Authentication Required</h1>
{"<div class='error'>" + error_message + "</div>" if error_message else ""}
<form method="POST" action="/login">
<input type="password" name="password" placeholder="Enter password" required autofocus>
<button type="submit">Login</button>
</form>
</div>
</body></html>"""

        html_bytes = html.encode('utf-8')
        self.send_response(HTTPStatus.UNAUTHORIZED if error_message else HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html_bytes)))
        self.end_headers()
        self.wfile.write(html_bytes)
    
    def do_POST(self):
        """Handle POST requests - login and file deletion."""
        # Parse path
        parsed_path = urllib.parse.urlparse(self.path)
        decoded_path = urllib.parse.unquote(parsed_path.path)

        # Handle login
        if decoded_path == "/login":
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length).decode('utf-8')
            params = urllib.parse.parse_qs(post_data)
            password = params.get('password', [''])[0]

            # Check password
            password_hash = hashlib.sha256(password.encode()).hexdigest()
            if password_hash == self.password_hash:
                # Generate session token
                token = secrets.token_urlsafe(32)
                self.session_tokens.add(token)

                # Redirect to home with session cookie
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", f"session={token}; Path=/; HttpOnly; SameSite=Strict")
                self.end_headers()
            else:
                self._send_login_page("Invalid password")
            return

        # Check auth for other POST requests
        if not self._check_auth():
            self._send_login_page()
            return

        # Handle file deletion
        if decoded_path.startswith("/delete/"):
            self._handle_delete(decoded_path[8:])
            return

        self._send_error(HTTPStatus.NOT_FOUND, "Not found")

    def do_GET(self):
        """Handle GET requests - serve files or show directory listing."""

        # Parse and decode the URL path
        parsed_path = urllib.parse.urlparse(self.path)
        decoded_path = urllib.parse.unquote(parsed_path.path)
        query_params = urllib.parse.parse_qs(parsed_path.query)

        # Check authentication first
        if not self._check_auth():
            self._send_login_page()
            return

        # Strip leading slash and handle root path
        requested_file = decoded_path.lstrip("/")

        # Root path → show file listing (optional feature)
        if not requested_file:
            self._serve_directory_listing()
            return

        # Check if force download is requested
        force_download = 'download' in query_params

        # Construct full file path
        file_path = os.path.join(self.share_directory, requested_file)
        
        # =================================================================
        # SECURITY: Prevent directory traversal attacks
        # =================================================================
        # Resolve to absolute path and verify it's within share directory
        real_share_dir = os.path.realpath(self.share_directory)
        real_file_path = os.path.realpath(file_path)
        
        if not real_file_path.startswith(real_share_dir + os.sep) and \
           real_file_path != real_share_dir:
            self._send_error(HTTPStatus.FORBIDDEN, "Access denied")
            return
        
        # =================================================================
        # FILE VALIDATION
        # =================================================================
        if not os.path.exists(real_file_path):
            self._send_error(HTTPStatus.NOT_FOUND, "File not found")
            return
        
        if os.path.isdir(real_file_path):
            # Could serve subdirectory listing, but keeping it simple
            self._send_error(HTTPStatus.FORBIDDEN, "Directory listing not allowed here")
            return
        
        if not os.path.isfile(real_file_path):
            self._send_error(HTTPStatus.FORBIDDEN, "Not a regular file")
            return
        
        # =================================================================
        # SERVE THE FILE
        # =================================================================
        self._serve_file(real_file_path, force_download)
    
    def do_HEAD(self):
        """Handle HEAD requests - same as GET but no body."""
        # Useful for clients checking file size before download
        self.do_GET()  # _serve_file handles HEAD correctly
    
    def _serve_file(self, file_path, force_download=False):
        """
        Stream a file to the client with proper headers.

        Key optimizations:
        - Never loads entire file into memory
        - Uses 64KB chunks for efficient streaming
        - Proper Content-Length allows progress bars
        - Content-Disposition forces download (not inline display)

        Args:
            file_path: Path to the file to serve
            force_download: If True, always use application/octet-stream to force download
        """
        try:
            file_size = os.path.getsize(file_path)
            file_name = os.path.basename(file_path)

            # Guess MIME type (fallback to binary stream)
            mime_type, _ = mimetypes.guess_type(file_path)
            if mime_type is None or force_download:
                # Force download by using generic binary type
                mime_type = "application/octet-stream"
            
            # =============================================================
            # RESPONSE HEADERS
            # =============================================================
            self.send_response(HTTPStatus.OK)
            
            # Content-Type: What kind of file
            self.send_header("Content-Type", mime_type)
            
            # Content-Length: Exact size (enables progress bars)
            self.send_header("Content-Length", str(file_size))
            
            # Content-Disposition: Force download with original filename
            # Using RFC 5987 encoding for non-ASCII filenames
            safe_filename = file_name.encode('ascii', 'ignore').decode('ascii')
            if safe_filename != file_name:
                # Has non-ASCII chars - use RFC 5987 encoding
                encoded_name = urllib.parse.quote(file_name)
                self.send_header(
                    "Content-Disposition",
                    f"attachment; filename=\"{safe_filename}\"; filename*=UTF-8''{encoded_name}"
                )
            else:
                self.send_header("Content-Disposition", f'attachment; filename="{file_name}"')
            
            # Accept-Ranges: Indicate we could support range requests
            # (Not implemented for simplicity, but header helps clients)
            self.send_header("Accept-Ranges", "bytes")
            
            # Cache-Control: Don't cache (files might change)
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            
            # Connection: Keep-alive for potential multiple downloads
            self.send_header("Connection", "keep-alive")
            
            self.end_headers()
            
            # =============================================================
            # HEAD REQUEST - Headers only, no body
            # =============================================================
            if self.command == "HEAD":
                return
            
            # =============================================================
            # STREAM FILE IN CHUNKS
            # =============================================================
            # This is where the magic happens:
            # - Open file in binary mode
            # - Read CHUNK_SIZE bytes at a time
            # - Write directly to socket
            # - OS handles TCP buffering and send optimization
            # - Memory usage stays constant regardless of file size
            
            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break  # EOF
                    try:
                        self.wfile.write(chunk)
                    except (BrokenPipeError, ConnectionResetError):
                        # Client disconnected - that's fine
                        break
            
        except PermissionError:
            self._send_error(HTTPStatus.FORBIDDEN, "Permission denied")
        except Exception as e:
            self._send_error(HTTPStatus.INTERNAL_SERVER_ERROR, str(e))

    def _handle_delete(self, filename):
        """Handle file deletion request."""
        try:
            # Decode and sanitize filename
            filename = urllib.parse.unquote(filename)
            file_path = os.path.join(self.share_directory, filename)

            # Security check
            real_share_dir = os.path.realpath(self.share_directory)
            real_file_path = os.path.realpath(file_path)

            if not real_file_path.startswith(real_share_dir + os.sep):
                self._send_error(HTTPStatus.FORBIDDEN, "Access denied")
                return

            if os.path.exists(real_file_path) and os.path.isfile(real_file_path):
                os.remove(real_file_path)
                print(f"{Colors.RED}✗ Deleted:{Colors.END} {filename}", flush=True)

                # Redirect back to home
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "/")
                self.end_headers()
            else:
                self._send_error(HTTPStatus.NOT_FOUND, "File not found")

        except Exception as e:
            print(f"{Colors.RED}✗ Delete failed:{Colors.END} {e}", flush=True)
            self._send_error(HTTPStatus.INTERNAL_SERVER_ERROR, f"Delete failed: {e}")

    def _serve_directory_listing(self):
        """
        Show available files at root URL.
        
        This is optional but useful - shows what's available without
        needing to know exact filenames.
        """
        try:
            real_share_dir = os.path.realpath(self.share_directory)
            
            # Get list of files (not subdirectories for simplicity)
            files = []
            for entry in os.scandir(real_share_dir):
                if entry.is_file():
                    size = entry.stat().st_size
                    files.append((entry.name, size))
            
            # Sort alphabetically
            files.sort(key=lambda x: x[0].lower())
            
            # Build simple HTML listing
            html_lines = [
                "<!DOCTYPE html>",
                "<html><head>",
                "<meta charset='utf-8'>",
                "<title>File Share</title>",
                "<style>",
                "body { font-family: monospace; padding: 20px; max-width: 1000px; margin: 0 auto; }",
                "h1 { border-bottom: 1px solid #ccc; padding-bottom: 10px; }",
                "button { padding: 10px 20px; background: #0066cc; color: white; border: none; border-radius: 4px; cursor: pointer; font-weight: bold; font-family: monospace; margin-left: 10px; }",
                "button:hover { background: #0052a3; }",
                "table { width: 100%; border-collapse: collapse; }",
                "td, th { text-align: left; padding: 8px; border-bottom: 1px solid #eee; }",
                "a { color: #0066cc; text-decoration: none; }",
                "a:hover { text-decoration: underline; }",
                ".size { color: #666; text-align: right; width: 100px; }",
                ".actions { text-align: center; width: 200px; }",
                ".download-btn { ",
                "  display: inline-block;",
                "  padding: 6px 12px;",
                "  background: #0066cc;",
                "  color: white !important;",
                "  border-radius: 4px;",
                "  font-weight: bold;",
                "  font-size: 12px;",
                "  transition: background 0.2s;",
                "  margin-right: 5px;",
                "}",
                ".download-btn:hover { background: #0052a3; text-decoration: none !important; }",
                ".delete-btn { background: #d32f2f; padding: 6px 12px; border-radius: 4px; font-size: 12px; margin: 0; }",
                ".delete-btn:hover { background: #b71c1c; }",
                ".empty { color: #999; font-style: italic; }",
                "</style>",
                "</head><body>",
                "<h1>📁 File Share Server</h1>",
                "<h2>📂 Available Files</h2>",
            ]
            
            if files:
                html_lines.append("<table>")
                html_lines.append("<tr><th>Filename</th><th class='size'>Size</th><th class='actions'>Actions</th></tr>")
                for name, size in files:
                    encoded_name = urllib.parse.quote(name)
                    human_size = self._human_readable_size(size)
                    html_lines.append(
                        f"<tr><td><a href='/{encoded_name}'>{self._escape_html(name)}</a></td>"
                        f"<td class='size'>{human_size}</td>"
                        f"<td class='actions'>"
                        f"<a href='/{encoded_name}?download' class='download-btn'>⬇ Download</a>"
                        f"<form method='POST' action='/delete/{encoded_name}' style='display:inline;' "
                        f"onsubmit='return confirm(\"Delete {self._escape_html(name)}?\")'>"
                        f"<button type='submit' class='delete-btn'>🗑 Delete</button>"
                        f"</form>"
                        f"</td></tr>"
                    )
                html_lines.append("</table>")
            else:
                html_lines.append("<p class='empty'>No files available.</p>")
            
            html_lines.extend([
                "<hr>",
                "<p style='color:#666;font-size:12px;'>Disposable File Server • CTRL+C to stop</p>",
                "</body></html>"
            ])
            
            html_content = "\n".join(html_lines).encode("utf-8")
            
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_content)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(html_content)
            
        except Exception as e:
            self._send_error(HTTPStatus.INTERNAL_SERVER_ERROR, str(e))
    
    def _send_error(self, status, message):
        """Send a simple error response."""
        body = f"{status.value} {status.phrase}: {message}".encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
    
    @staticmethod
    def _human_readable_size(size):
        """Convert bytes to human readable string."""
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if size < 1024:
                return f"{size:.1f} {unit}" if unit != "B" else f"{size} {unit}"
            size /= 1024
        return f"{size:.1f} PB"
    
    @staticmethod
    def _escape_html(text):
        """Escape HTML special characters."""
        return (text
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;"))


# =============================================================================
# UTILITY FUNCTIONS
# =============================================================================

def generate_qr_code(url):
    """Generate ASCII QR code for terminal display."""
    try:
        print(f"\n{Colors.BOLD}QR Code:{Colors.END}")
        print(f"{Colors.CYAN}Scan with your phone to access: {url}{Colors.END}\n")

        # Try to use qrcode library if available
        try:
            import qrcode
            qr = qrcode.QRCode(border=1)
            qr.add_data(url)
            qr.make()
            qr.print_ascii(invert=True)
        except ImportError:
            # Fallback: just show URL in a box
            box_width = len(url) + 4
            print("┌" + "─" * box_width + "┐")
            print(f"│  {url}  │")
            print("└" + "─" * box_width + "┘")
            print(f"\n{Colors.YELLOW}Tip: Install 'qrcode' for QR code display: pip install qrcode[pil]{Colors.END}")
    except Exception as e:
        print(f"{Colors.YELLOW}Could not generate QR code: {e}{Colors.END}")

def get_local_ip():
    """Get the local IP address."""
    try:
        # Create a socket to determine local IP
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except:
        return "127.0.0.1"

# =============================================================================
# MAIN ENTRY POINT
# =============================================================================

def main():
    """Parse arguments and start the server."""

    # Set UTF-8 encoding for Windows console
    if sys.platform == 'win32':
        try:
            sys.stdout.reconfigure(encoding='utf-8')
            sys.stderr.reconfigure(encoding='utf-8')
        except AttributeError:
            # Python < 3.7 doesn't have reconfigure
            import io
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', line_buffering=True)
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', line_buffering=True)

    parser = argparse.ArgumentParser(
        description="Disposable file sharing server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python share.py                                    # Serve ./shared on port 8000
  python share.py -d ~/Downloads -p 9000             # Custom folder and port
  python share.py --password secret --qr             # Password protected with QR code
  python share.py --public-url https://abc.ngrok.io  # With tunnel URL
  python share.py -b 127.0.0.1                       # Localhost only

Tunnel usage:
  VS Code: Use built-in port forwarding (easiest!)
    1. Start server, open PORTS tab, make port PUBLIC
    2. Copy forwarded URL
    3. Restart: python share.py --public-url <url> --qr

  ngrok: ngrok http 8000 → copy URL → restart with --public-url
        """
    )
    
    parser.add_argument(
        "-d", "--directory",
        default=DEFAULT_DIR,
        help=f"Directory to serve (default: {DEFAULT_DIR})"
    )
    
    parser.add_argument(
        "-p", "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Port to listen on (default: {DEFAULT_PORT})"
    )
    
    parser.add_argument(
        "-b", "--bind",
        default=DEFAULT_HOST,
        help=f"Address to bind to (default: {DEFAULT_HOST})"
    )

    parser.add_argument(
        "--password",
        help="Enable password protection (prompt for password if not provided)"
    )

    parser.add_argument(
        "--qr",
        action="store_true",
        help="Generate QR code for easy mobile access"
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"File Share Server v{__version__}"
    )

    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output"
    )

    parser.add_argument(
        "--public-url",
        help="Public URL for tunnel access (e.g., https://abc123.ngrok.io)"
    )

    args = parser.parse_args()

    # Disable colors if requested
    if args.no_color:
        Colors.disable()
    
    # Validate directory
    share_dir = os.path.abspath(args.directory)
    if not os.path.isdir(share_dir):
        print(f"Error: Directory does not exist: {share_dir}")
        print(f"Create it with: mkdir -p {args.directory}")
        sys.exit(1)
    
    # Count files
    file_count = sum(1 for f in os.scandir(share_dir) if f.is_file())

    # Handle password authentication
    if args.password is not None:
        if args.password == "":
            # Prompt for password
            password = getpass.getpass("Enter password for authentication: ")
        else:
            password = args.password

        # Store password hash
        FileShareHandler.password_hash = hashlib.sha256(password.encode()).hexdigest()
        auth_status = f"{Colors.GREEN}Enabled{Colors.END}"
    else:
        auth_status = f"{Colors.YELLOW}Disabled{Colors.END}"

    # Configure handler
    FileShareHandler.share_directory = share_dir

    # Create and start server
    server = ThreadingHTTPServer((args.bind, args.port), FileShareHandler)

    # Get local IP for display
    local_ip = get_local_ip()

    # Print simple startup message
    print()
    print(f"{Colors.BOLD}📁 File Share Server v{__version__}{Colors.END}")
    print(f"   {share_dir} ({file_count} files)")
    print()

    # Show URLs
    if args.public_url:
        print(f"{Colors.GREEN}→{Colors.END} {args.public_url}")
    else:
        print(f"{Colors.GREEN}→{Colors.END} http://localhost:{args.port}")
        if args.bind == "0.0.0.0":
            print(f"{Colors.GREEN}→{Colors.END} http://{local_ip}:{args.port} (network)")

    # Show password status if enabled
    if FileShareHandler.password_hash:
        print(f"{Colors.YELLOW}🔒{Colors.END} Password protected")

    print(f"Press {Colors.CYAN}CTRL+C{Colors.END} to stop")
    print()

    # Generate QR code if requested
    if args.qr:
        # Use public URL if provided, otherwise use local/network URL
        if args.public_url:
            qr_url = args.public_url
        elif args.bind == "0.0.0.0":
            qr_url = f"http://{local_ip}:{args.port}"
        else:
            qr_url = f"http://{args.bind}:{args.port}"
        generate_qr_code(qr_url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}Shutting down...{Colors.END}")
        server.shutdown()
        print(f"{Colors.GREEN}Server stopped. All access terminated.{Colors.END}")


if __name__ == "__main__":
    main()