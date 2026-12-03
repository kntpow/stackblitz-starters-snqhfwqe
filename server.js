require('dotenv').config();
const path = require('path');
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    username: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
    },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
    },
    password: { type: String, required: true },
    role: { type: String, enum: ['user', 'admin'], default: 'user' },
  },
  { timestamps: true }
);
const User = mongoose.model('User', userSchema);

const complaintSchema = new mongoose.Schema(
  {
    referenceNumber: { type: String, required: true, unique: true },
    title: { type: String, required: true, trim: true },
    description: { type: String, required: true, trim: true },
    category: { type: String, required: true, trim: true },
    submissionDate: { type: String, required: true },
    priority: {
      type: String,
      enum: ['Low', 'Medium', 'High'],
      default: 'Medium',
    },
    status: {
      type: String,
      enum: ['Pending', 'In Progress', 'Resolved'],
      default: 'Pending',
    },
    resolutionComment: { type: String, default: '' },
    author: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
    },
  },
  { timestamps: true }
);
const Complaint = mongoose.model('Complaint', complaintSchema);

async function ensureAdminAccount() {
  const existingAdmin = await User.findOne({ username: 'laughingprince' });
  if (!existingAdmin) {
    const hashedPassword = await bcrypt.hash('123454321', 10);
    await User.create({
      name: 'Admin',
      username: 'laughingprince',
      email: 'admin@campusvoice.edu',
      password: hashedPassword,
      role: 'admin',
    });
    console.log('Default admin account (laughingprince) initialized.');
  }
}

mongoose
  .connect(process.env.MONGO_URI)
  .then(async () => {
    console.log('Connected to MongoDB Atlas!');
    await ensureAdminAccount();
  })
  .catch((err) => console.error('MongoDB connection error:', err.message));

function generateRefNumber() {
  const dateStr = new Date().toISOString().slice(0, 10).replace(/-/g, '');
  const rand = Math.floor(1000 + Math.random() * 9000);
  return `CMP-${dateStr}-${rand}`;
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res
      .status(401)
      .json({ message: 'Authentication required. Please log in.' });
  }
  try {
    req.user = jwt.verify(header.split(' ')[1], process.env.JWT_SECRET);
    next();
  } catch {
    return res
      .status(401)
      .json({ message: 'Session expired. Please log in again.' });
  }
}

function adminMiddleware(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ message: 'Administrator access required.' });
  }
  next();
}

app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, username, email, password } = req.body;
    if (!name || !username || !email || !password) {
      return res.status(400).json({ message: 'All fields are required.' });
    }
    const cleanUsername = username.trim().toLowerCase();
    const cleanEmail = email.trim().toLowerCase();

    if (cleanUsername === 'laughingprince') {
      return res.status(400).json({ message: 'This username is reserved.' });
    }

    const exists = await User.findOne({
      $or: [{ username: cleanUsername }, { email: cleanEmail }],
    });
    if (exists) {
      return res
        .status(400)
        .json({ message: 'Username or email is already registered.' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    await User.create({
      name: name.trim(),
      username: cleanUsername,
      email: cleanEmail,
      password: hashedPassword,
      role: 'user',
    });

    res
      .status(201)
      .json({
        message: 'Student account created! Log in with your new credentials.',
      });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { identifier, password } = req.body;
    if (!identifier || !password) {
      return res
        .status(400)
        .json({ message: 'Username/email and password are required.' });
    }
    const cleanId = identifier.trim().toLowerCase();
    const user = await User.findOne({
      $or: [{ username: cleanId }, { email: cleanId }],
    });

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res
        .status(401)
        .json({ message: 'Invalid username/email or password.' });
    }

    const token = jwt.sign(
      {
        id: user._id,
        name: user.name,
        username: user.username,
        role: user.role,
      },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      token,
      user: {
        id: user._id,
        name: user.name,
        username: user.username,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/complaints', authMiddleware, async (req, res) => {
  try {
    const { title, description, category, priority, submissionDate } = req.body;
    if (!title || !description || !category) {
      return res
        .status(400)
        .json({ message: 'Title, description, and category are required.' });
    }

    const created = await Complaint.create({
      referenceNumber: generateRefNumber(),
      title: title.trim(),
      description: description.trim(),
      category,
      priority: priority || 'Medium',
      submissionDate: submissionDate || new Date().toISOString().slice(0, 10),
      status: 'Pending',
      author: req.user.id,
    });

    const populated = await created.populate('author', 'name username email');
    res.status(201).json(populated);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.get('/api/complaints', authMiddleware, async (req, res) => {
  try {
    const { search, status, category, priority } = req.query;
    const baseScope = req.user.role === 'admin' ? {} : { author: req.user.id };
    const filter = { ...baseScope };

    if (status && status !== 'All') filter.status = status;
    if (category && category !== 'All') filter.category = category;
    if (priority && priority !== 'All') filter.priority = priority;
    if (search && search.trim()) {
      const regex = new RegExp(search.trim(), 'i');
      filter.$or = [
        { title: regex },
        { description: regex },
        { referenceNumber: regex },
      ];
    }

    const complaints = await Complaint.find(filter)
      .populate('author', 'name username email')
      .sort({ createdAt: -1 });

    const allScoped = await Complaint.find(baseScope);
    const stats = {
      total: allScoped.length,
      pending: allScoped.filter((c) => c.status === 'Pending').length,
      inProgress: allScoped.filter((c) => c.status === 'In Progress').length,
      resolved: allScoped.filter((c) => c.status === 'Resolved').length,
    };

    res.json({ complaints, stats });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.get(
  '/api/complaints/track/:refNumber',
  authMiddleware,
  async (req, res) => {
    try {
      const ref = req.params.refNumber.trim().toUpperCase();
      const complaint = await Complaint.findOne({
        referenceNumber: ref,
      }).populate('author', 'name username');
      if (!complaint) {
        return res
          .status(404)
          .json({ message: 'No complaint found with that reference number.' });
      }
      if (
        req.user.role !== 'admin' &&
        complaint.author._id.toString() !== req.user.id
      ) {
        return res
          .status(403)
          .json({
            message: 'You can only track complaints from your own account.',
          });
      }
      res.json(complaint);
    } catch (err) {
      res.status(500).json({ message: err.message });
    }
  }
);

app.patch(
  '/api/complaints/:id',
  authMiddleware,
  adminMiddleware,
  async (req, res) => {
    try {
      const { status, resolutionComment } = req.body;
      const updates = {};
      if (status) {
        if (!['Pending', 'In Progress', 'Resolved'].includes(status)) {
          return res.status(400).json({ message: 'Invalid status.' });
        }
        updates.status = status;
      }
      if (typeof resolutionComment === 'string') {
        updates.resolutionComment = resolutionComment;
      }

      const updated = await Complaint.findByIdAndUpdate(
        req.params.id,
        updates,
        { new: true }
      ).populate('author', 'name username email');
      if (!updated) {
        return res.status(404).json({ message: 'Complaint not found.' });
      }
      res.json(updated);
    } catch (err) {
      res.status(500).json({ message: err.message });
    }
  }
);

const PORT = process.env.PORT || 5000;
app.listen(PORT, () =>
  console.log(`CampusVoice Backend running on port ${PORT}`)
);
