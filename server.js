const express = require('express');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'dev-secret';

app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));

const db = new sqlite3.Database(path.join(__dirname, 'blog.db'));

function initDb() {
  db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS posts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      userId INTEGER NOT NULL,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      createdAt TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(userId) REFERENCES users(id)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS comments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      postId INTEGER NOT NULL,
      userId INTEGER NOT NULL,
      text TEXT NOT NULL,
      createdAt TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(postId) REFERENCES posts(id),
      FOREIGN KEY(userId) REFERENCES users(id)
    )`);
  });
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing token' });

  try {
    const decoded = jwt.verify(token, SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

app.get('/api/health', (req, res) => res.json({ ok: true }));

app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Username and password are required' });

  const hashed = await bcrypt.hash(password, 10);
  db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username, hashed], function (err) {
    if (err) return res.status(400).json({ error: 'Username already exists' });
    const token = jwt.sign({ id: this.lastID, username }, SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: this.lastID, username } });
  });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Username and password are required' });

  db.get('SELECT * FROM users WHERE username = ?', [username], async (err, user) => {
    if (err || !user) return res.status(401).json({ error: 'Invalid credentials' });
    const isValid = await bcrypt.compare(password, user.password);
    if (!isValid) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id, username: user.username }, SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: user.id, username: user.username } });
  });
});

app.get('/api/posts', (req, res) => {
  db.all(`SELECT p.*, u.username FROM posts p JOIN users u ON p.userId = u.id ORDER BY p.id DESC`, [], (err, rows) => {
    if (err) return res.status(500).json({ error: 'Unable to fetch posts' });
    res.json(rows);
  });
});

app.post('/api/posts', authMiddleware, (req, res) => {
  const { title, content } = req.body;
  if (!title || !content) return res.status(400).json({ error: 'Title and content are required' });

  db.run('INSERT INTO posts (userId, title, content) VALUES (?, ?, ?)', [req.user.id, title, content], function (err) {
    if (err) return res.status(500).json({ error: 'Unable to create post' });
    res.status(201).json({ id: this.lastID, title, content, userId: req.user.id });
  });
});

app.put('/api/posts/:id', authMiddleware, (req, res) => {
  const { title, content } = req.body;
  db.get('SELECT * FROM posts WHERE id = ?', [req.params.id], (err, post) => {
    if (err || !post) return res.status(404).json({ error: 'Post not found' });
    if (post.userId !== req.user.id) return res.status(403).json({ error: 'Not allowed' });

    db.run('UPDATE posts SET title = ?, content = ? WHERE id = ?', [title || post.title, content || post.content, req.params.id], (updateErr) => {
      if (updateErr) return res.status(500).json({ error: 'Unable to update post' });
      res.json({ ok: true });
    });
  });
});

app.delete('/api/posts/:id', authMiddleware, (req, res) => {
  db.get('SELECT * FROM posts WHERE id = ?', [req.params.id], (err, post) => {
    if (err || !post) return res.status(404).json({ error: 'Post not found' });
    if (post.userId !== req.user.id) return res.status(403).json({ error: 'Not allowed' });

    db.run('DELETE FROM posts WHERE id = ?', [req.params.id], (deleteErr) => {
      if (deleteErr) return res.status(500).json({ error: 'Unable to delete post' });
      db.run('DELETE FROM comments WHERE postId = ?', [req.params.id]);
      res.json({ ok: true });
    });
  });
});

app.get('/api/posts/:id/comments', (req, res) => {
  db.all(`SELECT c.*, u.username FROM comments c JOIN users u ON c.userId = u.id WHERE c.postId = ? ORDER BY c.id ASC`, [req.params.id], (err, rows) => {
    if (err) return res.status(500).json({ error: 'Unable to fetch comments' });
    res.json(rows);
  });
});

app.post('/api/posts/:id/comments', authMiddleware, (req, res) => {
  const { text } = req.body;
  if (!text) return res.status(400).json({ error: 'Comment text is required' });

  db.get('SELECT * FROM posts WHERE id = ?', [req.params.id], (err, post) => {
    if (err || !post) return res.status(404).json({ error: 'Post not found' });
    db.run('INSERT INTO comments (postId, userId, text) VALUES (?, ?, ?)', [req.params.id, req.user.id, text], function (commentErr) {
      if (commentErr) return res.status(500).json({ error: 'Unable to add comment' });
      res.status(201).json({ id: this.lastID, postId: Number(req.params.id), userId: req.user.id, text });
    });
  });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDb();

app.listen(PORT, () => console.log(`Blog platform running on http://localhost:${PORT}`));
