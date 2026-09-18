require("dotenv").config();

const express = require("express");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { body, validationResult } = require("express-validator");

// Fail-safe check for mandatory environment variables
if (!process.env.SECRET_KEY) {
  console.error("FATAL ERROR: SECRET_KEY is not defined in .env file.");
  process.exit(1);
}

const SECRET_KEY = process.env.SECRET_KEY;
const PORT = process.env.PORT || 3030;
const app = express();

app.use(express.json());

// Database Setup & Migrations
const db = new Database("users.db");

db.prepare(`
  CREATE TABLE IF NOT EXISTS Users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    role TEXT DEFAULT 'user'
  )
`).run();

db.prepare(`
  CREATE TABLE IF NOT EXISTS Posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT,
    content TEXT,
    user_id INTEGER,
    FOREIGN KEY (user_id) REFERENCES Users(id)
  )
`).run();

try {
  db.prepare("ALTER TABLE Users ADD COLUMN bio TEXT").run();
} catch (err) {
  // Column already exists, safe to ignore
}

// Middlewares
const verifyToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access token required" });
  }

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) {
      return res.status(403).json({ error: "Invalid or expired token" });
    }
    req.user = user;
    next();
  });
};

const authorizeRoles = (allowedRoles) => {
  return (req, res, next) => {
    if (!req.user || !req.user.role) {
      return res.status(403).json({ message: "Forbidden: No role found" });
    }
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ message: "Forbidden: Insufficient privileges" });
    }
    next();
  };
};

const validatePostData = (req, res, next) => {
  const { title, content } = req.body;
  if (!title || title.trim().length < 3) {
    return res.status(400).json({ error: "Title is required and must be at least 3 characters long" });
  }
  if (!content || content.trim().length === 0) {
    return res.status(400).json({ error: "Content cannot be empty" });
  }
  next();
};

const validUserData = (req, res, next) => {
  const { email, password } = req.body;
  if (!email || !email.includes("@")) {
    return res.status(400).json({ error: "Valid email required" });
  }
  if (!password || password.length < 6) {
    return res.status(400).json({ error: "Password must be at least 6 characters" });
  }
  next();
};

// Auth & User Routes
app.post("/register", (req, res, next) => {
  const { username, password } = req.body;
  const hashedPassword = bcrypt.hashSync(password, 10);

  try {
    db.prepare("INSERT INTO Users (username, password, role) VALUES (?, ?, 'user')").run(username, hashedPassword);
    res.status(201).json({ message: "User registered successfully!" });
  } catch (err) {
    res.status(400).json({ error: "Username already exists" });
  }
});

app.post("/login", (req, res, next) => {
  const { username, password } = req.body;
  try {
    const user = db.prepare("SELECT * FROM Users WHERE username = ?").get(username);

    if (!user || !bcrypt.compareSync(password, user.password)) {
      return res.status(401).json({ message: "Invalid username or password" });
    }

    // Fixed: Including user id and role in JWT payload
    const token = jwt.sign(
      { id: user.id, username: user.username, role: user.role || "user" },
      SECRET_KEY,
      { expiresIn: "1h" }
    );
    res.json({ token });
  } catch (err) {
    next(err);
  }
});

app.get("/dashboard", verifyToken, (req, res) => {
  res.json({
    message: "Welcome to the protected dashboard!",
    user: req.user.username,
    role: req.user.role
  });
});

app.get("/users", (req, res, next) => {
  try {
    const users = db.prepare("SELECT id, username, role FROM Users").all();
    res.json({ count: users.length, users });
  } catch (err) {
    next(err);
  }
});

app.get("/profile", verifyToken, (req, res, next) => {
  try {
    const user = db.prepare("SELECT id, username, bio, role FROM Users WHERE username = ?").get(req.user.username);
    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }
    res.json({ profile: user });
  } catch (err) {
    next(err);
  }
});

app.put("/update-password", verifyToken, (req, res, next) => {
  const { oldPassword, newPassword } = req.body;

  try {
    const user = db.prepare("SELECT * FROM Users WHERE username = ?").get(req.user.username);
    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    if (!bcrypt.compareSync(oldPassword, user.password)) {
      return res.status(401).json({ error: "Incorrect old password" });
    }

    const hashedNewPassword = bcrypt.hashSync(newPassword, 10);
    db.prepare("UPDATE Users SET password = ? WHERE username = ?").run(hashedNewPassword, req.user.username);

    res.json({ message: "Password updated successfully!" });
  } catch (err) {
    next(err);
  }
});

app.put("/profile/bio", verifyToken, body("bio").trim().notEmpty().isLength({ max: 200 }), (req, res, next) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const { bio } = req.body;
  try {
    db.prepare("UPDATE Users SET bio = ? WHERE username = ?").run(bio, req.user.username);
    res.json({ message: "Bio updated successfully!", bio });
  } catch (err) {
    next(err);
  }
});

app.delete("/api/users/:id", verifyToken, authorizeRoles(["admin"]), (req, res, next) => {
  const userId = req.params.id;
  try {
    const stmt = db.prepare("DELETE FROM Users WHERE id = ?");
    const result = stmt.run(userId);

    if (result.changes === 0) {
      return res.status(404).json({ error: "User not found" });
    }
    res.json({ message: `User ${userId} deleted successfully` });
  } catch (err) {
    next(err);
  }
});

// Single, Consolidated Post Routes
app.get("/posts", (req, res, next) => {
  try {
    const posts = db.prepare(`
      SELECT Posts.id, Posts.title, Posts.content, Users.username 
      FROM Posts 
      JOIN Users ON Posts.user_id = Users.id
    `).all();
    res.json(posts);
  } catch (err) {
    next(err);
  }
});

app.post("/posts", verifyToken, validatePostData, (req, res, next) => {
  const { title, content } = req.body;
  try {
    const user = db.prepare("SELECT id FROM Users WHERE username = ?").get(req.user.username);
    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    const result = db.prepare("INSERT INTO Posts (title, content, user_id) VALUES (?, ?, ?)").run(title, content, user.id);
    res.status(201).json({
      message: "Post created successfully!",
      postId: result.lastInsertRowid,
      title,
      content
    });
  } catch (err) {
    next(err);
  }
});

app.put("/posts/:id", verifyToken, validatePostData, (req, res, next) => {
  const postId = req.params.id;
  const { title, content } = req.body;

  try {
    const user = db.prepare("SELECT id, role FROM Users WHERE username = ?").get(req.user.username);
    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    const post = db.prepare("SELECT * FROM Posts WHERE id = ?").get(postId);
    if (!post) {
      return res.status(404).json({ error: "Post not found" });
    }

    if (post.user_id !== user.id && user.role !== "admin") {
      return res.status(403).json({ error: "Unauthorized to update this post" });
    }

    db.prepare("UPDATE Posts SET title = ?, content = ? WHERE id = ?").run(title, content, postId);
    res.json({ message: "Post updated successfully!", postId, title, content });
  } catch (err) {
    next(err);
  }
});

// Centralized Error-Handling Middleware
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: "Internal Server Error", message: err.message });
});

app.listen(PORT, () => console.log(`Server running on port ${PORT}`));