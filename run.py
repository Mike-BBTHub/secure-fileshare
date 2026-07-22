"""
Entry point — run the Flask application.
Usage:  python run.py
"""

from app import create_app

app = create_app()

if __name__ == '__main__':
    print("\n🔒 SecureShare — Secure E2E Encrypted File Sharing System")
    print("   Open your browser at: http://127.0.0.1:5000\n")
    app.run(debug=True, host='127.0.0.1', port=5000)
