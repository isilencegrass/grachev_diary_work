const express = require('express')
const cors = require('cors')
const jwt = require('jsonwebtoken')
const bcrypt = require('bcrypt')
const path = require('path')
const sqlite3 = require('sqlite3').verbose()

const app = express()
const PORT = process.env.PORT || 3000
const JWT_SECRET = process.env.JWT_SECRET || 'supersecretkey'

app.use(cors())
app.use(express.json())

const db = new sqlite3.Database('./diary.db')

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE,
      password_hash TEXT,
      created_at TEXT
    )
  `)

  db.run(`
    CREATE TABLE IF NOT EXISTS entries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      title TEXT,
      content TEXT,
      mood TEXT DEFAULT 'neutral',
      created_at TEXT,
      updated_at TEXT,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )
  `)
})

function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1]
  if (!token) return res.status(401).json({ error: 'Нет токена' })

  try {
    const decoded = jwt.verify(token, JWT_SECRET)
    req.user = decoded
    next()
  } catch {
    res.status(401).json({ error: 'Неверный токен' })
  }
}

function generateToken(user) {
  return jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' })
}

app.post('/api/register', async (req, res) => {
  const { username, password } = req.body
  if (!username || !password) return res.status(400).json({ error: 'Заполни всё' })

  const hash = await bcrypt.hash(password, 10)
  const now = new Date().toISOString()

  db.run(
    'INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)',
    [username, hash, now],
    function(err) {
      if (err) return res.status(400).json({ error: 'Пользователь существует' })
      const user = { id: this.lastID, username }
      res.json({ token: generateToken(user), user })
    }
  )
})

app.post('/api/login', (req, res) => {
  const { username, password } = req.body

  db.get('SELECT * FROM users WHERE username = ?', [username], async (err, user) => {
    if (!user) return res.status(401).json({ error: 'Неверный логин или пароль' })

    const ok = await bcrypt.compare(password, user.password_hash)
    if (!ok) return res.status(401).json({ error: 'Неверный логин или пароль' })

    res.json({
      token: generateToken(user),
      user: { id: user.id, username: user.username }
    })
  })
})

app.get('/api/entries', auth, (req, res) => {
  db.all(
    'SELECT * FROM entries WHERE user_id = ? ORDER BY datetime(created_at) DESC',
    [req.user.id],
    (err, rows) => {
      if (err) return res.status(500).json({ error: 'Ошибка БД' })
      res.json(rows)
    }
  )
})

app.post('/api/entries', auth, (req, res) => {
  const { title, content, mood } = req.body
  const now = new Date().toISOString()

  db.run(
    `INSERT INTO entries (user_id, title, content, mood, created_at, updated_at)
     VALUES (?,?,?,?,?,?)`,
    [req.user.id, title, content, mood, now, now],
    function(err) {
      if (err) return res.status(500).json({ error: 'Ошибка БД' })
      db.get('SELECT * FROM entries WHERE id = ?', [this.lastID], (e, row) => {
        res.json(row)
      })
    }
  )
})

app.put('/api/entries/:id', auth, (req, res) => {
  const { title, content, mood } = req.body
  const now = new Date().toISOString()

  db.run(
    `UPDATE entries
     SET title=?, content=?, mood=?, updated_at=?
     WHERE id=? AND user_id=?`,
    [title, content, mood, now, req.params.id, req.user.id],
    function(err) {
      if (err) return res.status(500).json({ error: 'Ошибка БД' })
      res.json({ success: true })
    }
  )
})

app.delete('/api/entries/:id', auth, (req, res) => {
  db.run('DELETE FROM entries WHERE id=? AND user_id=?',
    [req.params.id, req.user.id],
    function(err) {
      if (err) return res.status(500).json({ error: 'Ошибка БД' })
      res.json({ success: true })
    }
  )
})

app.use(express.static(path.join(__dirname, 'public')))
app.get('*', (req, res) =>
  res.sendFile(path.join(__dirname, 'public', 'index.html'))
)

app.listen(PORT, () => console.log('Server started on port ' + PORT))
