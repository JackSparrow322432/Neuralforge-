const jwtSecret = process.env.JWT_SECRET;
if (!jwtSecret) throw new Error("JWT_SECRET is not set");
mongoose.connect(process.env.MONGODB_URI);
const defaults = { password: "your_password_here" };
