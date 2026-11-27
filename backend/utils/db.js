const mongoose = require('mongoose');

// Reuse one connection across serverless invocations (and across local requests).
let cached = global.__bhoomiMongo;
if (!cached) cached = global.__bhoomiMongo = { conn: null, promise: null };

module.exports = async function connectDB() {
  if (!process.env.JWT_SECRET) throw new Error('JWT_SECRET is not set. Add it in the Vercel environment variables.');
  if (!process.env.MONGODB_URI) throw new Error('MONGODB_URI is not set. Add it in the Vercel environment variables.');
  if (cached.conn && mongoose.connection.readyState === 1) return cached.conn;
  if (!cached.promise) {
    cached.promise = mongoose.connect(process.env.MONGODB_URI, {
      serverSelectionTimeoutMS: 10000,
      socketTimeoutMS: 45000,
      maxPoolSize: 5,
      bufferCommands: false
    }).catch(err => { cached.promise = null; throw err; });
  }
  cached.conn = await cached.promise;
  return cached.conn;
};
