from flask import Flask, render_template, request, send_file, redirect, url_for, session, flash, send_from_directory
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import os, base64
from functools import wraps
from urllib.parse import quote

app = Flask(__name__)
app.secret_key = "ganti-ini-dengan-string-acak-yang-panjang"

UPLOAD_FOLDER = 'uploads'
ENCRYPTED_FOLDER = 'encrypted'
DECRYPTED_FOLDER = 'decrypted'

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(ENCRYPTED_FOLDER, exist_ok=True)
os.makedirs(DECRYPTED_FOLDER, exist_ok=True)

USERS = {
    "kepsek": {"password": "kepsek123", "role": "kepsek"},
    "maulana": {"password": "maulana123", "role": "tutor"},
    "reza": {"password": "reza123", "role": "tutor"},
    "hantu": {"password": "hantu123", "role": "tutor"}
}

# Nomor WhatsApp tujuan default
WA_NUMBERS = {
    "kepsek": {
        "Reza": "081362685887",
        "Maulana": "089514865262",
        "hantu": "081367782248"
    },
    "tutor": {
        "Kepsek": "085275913132"
    }
}

# ====================== AUTH ======================
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            flash("Silakan login terlebih dahulu.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

# ====================== AES HELPERS ======================
def get_cipher(key: str):
    key_bytes = key.encode('utf-8')
    key_padded = key_bytes.ljust(32, b'\0')[:32]  # AES-256
    return AES.new(key_padded, AES.MODE_CBC, iv=b'\0' * 16)

def abs_url(path_str: str) -> str:
    return request.url_root.rstrip('/') + path_str

def make_wa_links(out_name, download_url_abs):
    """Generate WhatsApp share links default (tanpa extra_number)."""
    role = session.get("role")

    wa_links = []
    if role == "kepsek":
        for nama, nomor in WA_NUMBERS["kepsek"].items():
            wa_text = f"Halo {nama}, ini file ({out_name}), silakan unduh:\n{download_url_abs}"
            wa_link = f"https://wa.me/62{nomor.lstrip('0')}?text=" + quote(wa_text)
            wa_links.append({"nama": nama, "nomor": nomor, "link": wa_link})
    else:
        for nama, nomor in WA_NUMBERS["tutor"].items():
            wa_text = f"Halo {nama}, ini file ({out_name}), silakan unduh:\n{download_url_abs}"
            wa_link = f"https://wa.me/62{nomor.lstrip('0')}?text=" + quote(wa_text)
            wa_links.append({"nama": nama, "nomor": nomor, "link": wa_link})

    return wa_links

# ====================== ROUTES ======================
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        role = request.form.get("role")
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        if username in USERS and USERS[username]["password"] == password and USERS[username]["role"] == role:
            session["user"] = username
            session["role"] = role
            flash(f"Login berhasil sebagai {role.upper()}", "success")
            return redirect(url_for('index'))
        else:
            flash("Username, password, atau role salah.", "danger")
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    session.pop("user", None)
    session.pop("role", None)
    flash("Anda telah logout.", "info")
    return redirect(url_for('login'))

@app.route('/', methods=['GET'])
@login_required
def index():
    return render_template('index.html', username=session.get("user"))

# ====== ROUTE DOWNLOAD ======
@app.route('/download/encrypted/<path:filename>')
@login_required
def download_encrypted(filename):
    return send_from_directory(ENCRYPTED_FOLDER, filename, as_attachment=True)

@app.route('/download/decrypted/<path:filename>')
@login_required
def download_decrypted(filename):
    return send_from_directory(DECRYPTED_FOLDER, filename, as_attachment=True)

# ====== ENKRIP ======
@app.route('/encrypt', methods=['POST'])
@login_required
def encrypt():
    file = request.files['file']
    key = request.form['key']

    if file and key:
        file_path = os.path.join(UPLOAD_FOLDER, file.filename)
        file.save(file_path)

        with open(file_path, 'rb') as f:
            data = f.read()

        cipher = get_cipher(key)
        encrypted_data = cipher.encrypt(pad(data, AES.block_size))

        encrypted_b64 = base64.b64encode(encrypted_data)

        out_name = file.filename + '.enc'
        encrypted_path = os.path.join(ENCRYPTED_FOLDER, out_name)
        with open(encrypted_path, 'wb') as f:
            f.write(encrypted_b64)

        download_path = url_for('download_encrypted', filename=out_name)
        download_url_abs = abs_url(download_path)
        wa_links = make_wa_links(out_name, download_url_abs)  # UPDATE: tanpa extra_number

        flash("Enkripsi berhasil. File hanya berisi data terenkripsi dokumen aslinya.", "success")
        return render_template(
            'index.html',
            username=session.get("user"),
            result_type='encrypt',
            filename=out_name,
            download_url=download_path,
            wa_links=wa_links
        )

    flash('Error: File dan key diperlukan!', 'danger')
    return redirect(url_for('index'))

# ====== DEKRIP ======
@app.route('/decrypt', methods=['POST'])
@login_required
def decrypt():
    file = request.files['file']
    key = request.form['key']

    if file and key:
        file_path = os.path.join(UPLOAD_FOLDER, file.filename)
        file.save(file_path)

        with open(file_path, 'rb') as f:
            encrypted_b64 = f.read()

        try:
            encrypted_data = base64.b64decode(encrypted_b64)
        except Exception:
            flash("Format file terenkripsi salah (harus Base64).", "danger")
            return redirect(url_for('index'))

        cipher = get_cipher(key)
        try:
            decrypted_data = unpad(cipher.decrypt(encrypted_data), AES.block_size)
        except ValueError:
            flash("Dekripsi gagal: kemungkinan kunci salah atau file rusak.", "danger")
            return redirect(url_for('index'))

        out_name = file.filename.replace('.enc', '')
        decrypted_path = os.path.join(DECRYPTED_FOLDER, out_name)
        with open(decrypted_path, 'wb') as f:
            f.write(decrypted_data)

        download_path = url_for('download_decrypted', filename=out_name)
        download_url_abs = abs_url(download_path)
        wa_links = make_wa_links(out_name, download_url_abs)  # UPDATE: tanpa extra_number

        flash("Dekripsi berhasil. Isi file kembali ke bentuk asli.", "success")
        return render_template(
            'index.html',
            username=session.get("user"),
            result_type='decrypt',
            filename=out_name,
            download_url=download_path,
            wa_links=wa_links
        )

    flash('Error: File dan key diperlukan!', 'danger')
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True, port=8080)
