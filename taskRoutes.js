const express = require("express");
const Task = require("../models/Task");
const auth = require("../middleware/auth");
const authorize = require("../middleware/roles");

const router = express.Router();

// all routes below require auth
router.use(auth);

// GET /api/v1/tasks  (admin sees all, user sees own)
router.get("/", async (req, res, next) => {
  try {
    const query =
      req.user.role === "admin" ? {} : { owner: req.user.id };
    const tasks = await Task.find(query).sort({ createdAt: -1 });
    res.json(tasks);
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/tasks
router.post("/", async (req, res, next) => {
  try {
    const { title, description, status } = req.body;
    if (!title) {
      return res.status(400).json({ message: "Title is required" });
    }
    const task = await Task.create({
      title,
      description,
      status,
      owner: req.user.id,
    });
    res.status(201).json(task);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/tasks/:id
router.get("/:id", async (req, res, next) => {
  try {
    const task = await Task.findById(req.params.id);
    if (!task) return res.status(404).json({ message: "Task not found" });

    if (req.user.role !== "admin" && task.owner.toString() !== req.user.id) {
      return res.status(403).json({ message: "Forbidden" });
    }
    res.json(task);
  } catch (err) {
    next(err);
  }
});

// PUT /api/v1/tasks/:id
router.put("/:id", async (req, res, next) => {
  try {
    const task = await Task.findById(req.params.id);
    if (!task) return res.status(404).json({ message: "Task not found" });

    if (req.user.role !== "admin" && task.owner.toString() !== req.user.id) {
      return res.status(403).json({ message: "Forbidden" });
    }

    const { title, description, status } = req.body;
    if (title !== undefined) task.title = title;
    if (description !== undefined) task.description = description;
    if (status !== undefined) task.status = status;

    await task.save();
    res.json(task);
  } catch (err) {
    next(err);
  }
});

// DELETE /api/v1/tasks/:id
router.delete("/:id", async (req, res, next) => {
  try {
    const task = await Task.findById(req.params.id);
    if (!task) return res.status(404).json({ message: "Task not found" });

    if (req.user.role !== "admin" && task.owner.toString() !== req.user.id) {
      return res.status(403).json({ message: "Forbidden" });
    }

    await task.deleteOne();
    res.status(204).send();
  } catch (err) {
    next(err);
  }
});

// Admin-only example: list all tasks with owners
router.get("/admin/all", authorize("admin"), async (req, res, next) => {
  try {
    const tasks = await Task.find({}).populate("owner", "email role");
    res.json(tasks);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
