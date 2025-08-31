// server.js
import express from "express";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import cors from "cors";
import multer from "multer";
import path from "path";
import { fileURLToPath } from "url";
import sqlite3 from "sqlite3";
import { open } from "sqlite";

// ----------------- SETUP -----------------
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = 5000;

app.use(cors());
app.use(express.json());
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

// ----------------- DATABASE -----------------
const db = await open({
  filename: "./database.db",
  driver: sqlite3.Database,
});

// Create tables if not exist
await db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE,
    password TEXT
  );

  CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT,
    gallery TEXT
  );
`);

// ----------------- MULTER (UPLOADS) -----------------
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, "uploads/"),
  filename: (req, file, cb) =>
    cb(null, Date.now() + path.extname(file.originalname)),
});
const upload = multer({ storage });

// ----------------- JWT HELPER -----------------
const verifyToken = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, "SECRET_KEY");
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid token" });
  }
};

// ----------------- USER ENDPOINTS -----------------
app.post("/register", async (req, res) => {
  const { email, password } = req.body;

  try {
    const hashed = await bcrypt.hash(password, 10);
    await db.run("INSERT INTO users (email, password) VALUES (?, ?)", [
      email,
      hashed,
    ]);
    res.json({ message: "Account created" });
  } catch (err) {
    res.status(400).json({ error: "User already exists" });
  }
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = await db.get("SELECT * FROM users WHERE email = ?", [email]);
  if (!user) return res.status(400).json({ error: "User not found" });

  const valid = await bcrypt.compare(password, user.password);
  if (!valid) return res.status(400).json({ error: "Invalid password" });

  const token = jwt.sign({ email }, "SECRET_KEY", { expiresIn: "1h" });
  res.json({ token });
});

app.get("/users", verifyToken, async (req, res) => {
  const rows = await db.all("SELECT email FROM users");
  res.json(rows);
});

app.delete("/users/:email", verifyToken, async (req, res) => {
  const { email } = req.params;
  const result = await db.run("DELETE FROM users WHERE email = ?", [email]);
  if (result.changes === 0)
    return res.status(404).json({ message: "User not found" });

  res.json({ message: `User ${email} deleted successfully` });
});

// ----------------- EVENT ENDPOINTS -----------------
app.post(
  "/upload",
  verifyToken,
  upload.array("images", 10),
  async (req, res) => {
    if (!req.files || req.files.length === 0)
      return res.status(400).json({ message: "No files uploaded" });

    const gallery = JSON.stringify(
      req.files.map((f) => `/uploads/${f.filename}`)
    );
    const title = req.body.title || "Untitled Event";

    const result = await db.run(
      "INSERT INTO events (title, gallery) VALUES (?, ?)",
      [title, gallery]
    );

    res.json({
      message: "Event created successfully!",
      event: { id: result.lastID, title, gallery: JSON.parse(gallery) },
    });
  }
);

app.get("/events", async (req, res) => {
  const rows = await db.all("SELECT * FROM events");
  const events = rows.map((e) => ({
    id: e.id,
    title: e.title,
    gallery: JSON.parse(e.gallery),
  }));
  res.json(events);
});

app.put("/events/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  const { title } = req.body;

  const result = await db.run("UPDATE events SET title = ? WHERE id = ?", [
    title,
    id,
  ]);
  if (result.changes === 0)
    return res.status(404).json({ message: "Event not found" });

  res.json({ message: "Event updated!" });
});

app.delete("/events/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  const result = await db.run("DELETE FROM events WHERE id = ?", [id]);
  if (result.changes === 0)
    return res.status(404).json({ message: "Event not found" });

  res.json({ message: "Event deleted successfully!" });
});

app.post(
  "/events/:id/images",
  verifyToken,
  upload.array("images", 10),
  async (req, res) => {
    const { id } = req.params;
    const event = await db.get("SELECT * FROM events WHERE id = ?", [id]);
    if (!event) return res.status(404).json({ message: "Event not found" });

    const currentGallery = JSON.parse(event.gallery);
    const newImages = req.files.map((f) => `/uploads/${f.filename}`);
    const updatedGallery = [...currentGallery, ...newImages];

    await db.run("UPDATE events SET gallery = ? WHERE id = ?", [
      JSON.stringify(updatedGallery),
      id,
    ]);

    res.json({ message: "Images added successfully!" });
  }
);

app.delete("/events/:id/images/:index", verifyToken, async (req, res) => {
  const { id, index } = req.params;
  const event = await db.get("SELECT * FROM events WHERE id = ?", [id]);
  if (!event) return res.status(404).json({ message: "Event not found" });

  const gallery = JSON.parse(event.gallery);
  const i = parseInt(index);
  if (i < 0 || i >= gallery.length)
    return res.status(400).json({ message: "Invalid image index" });

  gallery.splice(i, 1);

  await db.run("UPDATE events SET gallery = ? WHERE id = ?", [
    JSON.stringify(gallery),
    id,
  ]);

  res.json({ message: "Image deleted successfully!" });
});

// ----------------- ROOT -----------------
app.get("/", (req, res) => {
  res.send("✅ Server running with SQLite");
});

app.listen(PORT, () =>
  console.log(`✅ Server running on http://localhost:${PORT}`)
);
