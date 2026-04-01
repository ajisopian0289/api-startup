const express = require('express');
const mysql = require('mysql2');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const app = express();
const PORT = 3000;
require('dotenv').config();

app.use(express.json());

const SECRET_KEY = process.env.SECRET_KEY;

// ==============================
// 1. KONEKSI KE MYSQL
// ==============================
const db = mysql.createConnection({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME
});

db.connect((err) => {
  if (err) {
    console.log('❌ Gagal koneksi ke MySQL:', err.message);
    return;
  }
  console.log('✅ Terhubung ke MySQL!');
});

// ==============================
// 2. MIDDLEWARE AUTENTIKASI
// ==============================
const authMiddleware = (req, res, next) => {
  const token = req.headers['authorization'];

  if (!token) {
    return res.status(401).json({ pesan: '❌ Token tidak ada, akses ditolak!' });
  }

  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ pesan: '❌ Token tidak valid!' });
  }
};

// ==============================
// 3. ENDPOINT AUTH
// ==============================

// REGISTER - Daftar akun baru
app.post('/register', async (req, res) => {
  const { nama, email, password } = req.body;
  const hashedPassword = await bcrypt.hash(password, 10);

  db.query(
    'INSERT INTO user (nama, email, password) VALUES (?, ?, ?)',
    [nama, email, hashedPassword],
    (err, hasil) => {
      if (err) return res.status(400).json({ pesan: 'Email sudah digunakan!', error: err.message });
      res.status(201).json({ pesan: '✅ Registrasi berhasil!' });
    }
  );
});

// LOGIN - Masuk & dapat token
app.post('/login', (req, res) => {
  const { email, password } = req.body;

  db.query('SELECT * FROM user WHERE email = ?', [email], async (err, hasil) => {
    if (err || hasil.length === 0) {
      return res.status(401).json({ pesan: '❌ Email atau password salah!' });
    }

    const user = hasil[0];
    const passwordValid = await bcrypt.compare(password, user.password);

    if (!passwordValid) {
      return res.status(401).json({ pesan: '❌ Email atau password salah!' });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email },
      SECRET_KEY,
      { expiresIn: '1d' }
    );

    res.json({ pesan: '✅ Login berhasil!', token });
  });
});

// ==============================
// 4. ENDPOINT PRODUK (DILINDUNGI)
// ==============================

// GET - Ambil semua produk (butuh token!)
app.get('/produk', authMiddleware, (req, res) => {
  db.query('SELECT * FROM produk', (err, hasil) => {
    if (err) return res.status(500).json({ pesan: 'Gagal mengambil data', error: err.message });
    res.json(hasil);
  });
});

// POST - Tambah produk (butuh token!)
app.post('/produk', authMiddleware, (req, res) => {
  const { nama, harga, stok } = req.body;
  db.query(
    'INSERT INTO produk (nama, harga, stok) VALUES (?, ?, ?)',
    [nama, harga, stok],
    (err, hasil) => {
      if (err) return res.status(400).json({ pesan: 'Gagal menambahkan produk', error: err.message });
      res.status(201).json({ pesan: 'Produk berhasil ditambahkan!', id: hasil.insertId });
    }
  );
});

// PUT - Update produk (butuh token!)
app.put('/produk/:id', authMiddleware, (req, res) => {
  const { nama, harga, stok } = req.body;
  db.query(
    'UPDATE produk SET nama=?, harga=?, stok=? WHERE id=?',
    [nama, harga, stok, req.params.id],
    (err) => {
      if (err) return res.status(400).json({ pesan: 'Gagal update produk', error: err.message });
      res.json({ pesan: 'Produk berhasil diupdate!' });
    }
  );
});

// DELETE - Hapus produk (butuh token!)
app.delete('/produk/:id', authMiddleware, (req, res) => {
  db.query(
    'DELETE FROM produk WHERE id=?',
    [req.params.id],
    (err) => {
      if (err) return res.status(400).json({ pesan: 'Gagal hapus produk', error: err.message });
      res.json({ pesan: 'Produk berhasil dihapus!' });
    }
  );
});

app.listen(PORT, () => {
  console.log(`🚀 Server berjalan di http://localhost:${PORT}`);
});