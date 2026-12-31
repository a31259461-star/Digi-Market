const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const helmet = require('helmet');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const DATA = path.join(ROOT, 'data');
const UPLOADS = path.join(ROOT, 'uploads');
fs.mkdirSync(DATA, { recursive: true });
fs.mkdirSync(UPLOADS, { recursive: true });

const db = new Database(path.join(DATA, 'market.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 password TEXT NOT NULL, bio TEXT DEFAULT '', role TEXT DEFAULT 'user',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS listings (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, title TEXT NOT NULL,
 description TEXT NOT NULL, category TEXT NOT NULL, price REAL NOT NULL,
 file_name TEXT, original_name TEXT, status TEXT DEFAULT 'pending',
 views INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS favorites (
 user_id INTEGER NOT NULL, listing_id INTEGER NOT NULL,
 PRIMARY KEY(user_id, listing_id)
);
CREATE TABLE IF NOT EXISTS reviews (
 id INTEGER PRIMARY KEY AUTOINCREMENT, listing_id INTEGER NOT NULL,
 author_id INTEGER NOT NULL, seller_id INTEGER NOT NULL, rating INTEGER NOT NULL,
 body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sender_id INTEGER NOT NULL,
 receiver_id INTEGER NOT NULL, listing_id INTEGER, body TEXT NOT NULL,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);
const adminEmail = (process.env.ADMIN_EMAIL || 'admin@digimarket.local').toLowerCase();
const adminPassword = process.env.ADMIN_PASSWORD || 'ChangeThisAdminPassword123!';
if (!db.prepare('SELECT id FROM users WHERE email=?').get(adminEmail)) {
  db.prepare('INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)')
    .run('DIGI MARKET Admin', adminEmail, bcrypt.hashSync(adminPassword, 12), 'admin');
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.db', dir: DATA }),
  secret: process.env.SESSION_SECRET || 'dev-only-change-this-secret-before-deploying',
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000*60*60*24*7 }
}));
app.use('/uploads', express.static(UPLOADS, { fallthrough: false }));
app.use(express.static(path.join(ROOT, 'public')));

const userView = u => u && ({ id:u.id, name:u.name, email:u.email, bio:u.bio, role:u.role, created_at:u.created_at });
const current = req => req.session.userId ? db.prepare('SELECT * FROM users WHERE id=?').get(req.session.userId) : null;
const auth = (req,res,next) => current(req) ? next() : res.status(401).json({error:'Сначала войдите в аккаунт.'});
const admin = (req,res,next) => current(req)?.role === 'admin' ? next() : res.status(403).json({error:'Доступ только для администратора.'});
const listingQuery = `
SELECT l.*, u.name AS seller_name,
 (SELECT ROUND(AVG(rating),1) FROM reviews r WHERE r.seller_id=u.id) AS seller_rating,
 (SELECT COUNT(*) FROM reviews r WHERE r.seller_id=u.id) AS review_count
FROM listings l JOIN users u ON u.id=l.user_id`;

app.get('/api/me', (req,res) => res.json({ user:userView(current(req)) }));
app.post('/api/register', (req,res) => {
  const {name,email,password} = req.body || {};
  if (!name?.trim() || !email?.trim() || !password || password.length < 8) return res.status(400).json({error:'Укажите имя, email и пароль минимум из 8 символов.'});
  try {
    const info = db.prepare('INSERT INTO users(name,email,password) VALUES(?,?,?)')
      .run(name.trim().slice(0,50), email.trim().toLowerCase(), bcrypt.hashSync(password,12));
    req.session.userId = info.lastInsertRowid;
    res.json({user:userView(current(req))});
  } catch { res.status(409).json({error:'Этот email уже зарегистрирован.'}); }
});
app.post('/api/login', (req,res) => {
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(String(req.body.email||'').trim().toLowerCase());
  if (!u || !bcrypt.compareSync(String(req.body.password||''),u.password)) return res.status(401).json({error:'Неверный email или пароль.'});
  req.session.userId=u.id; res.json({user:userView(u)});
});
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.patch('/api/profile',auth,(req,res)=>{
  const name=String(req.body.name||'').trim().slice(0,50), bio=String(req.body.bio||'').trim().slice(0,500);
  if(!name) return res.status(400).json({error:'Имя не может быть пустым.'});
  db.prepare('UPDATE users SET name=?,bio=? WHERE id=?').run(name,bio,req.session.userId);
  res.json({user:userView(current(req))});
});

app.get('/api/listings',(req,res)=>{
  const q=String(req.query.q||'').trim(), category=String(req.query.category||'').trim();
  const sort=['new','price_asc','price_desc','popular'].includes(req.query.sort)?req.query.sort:'new';
  let sql=listingQuery+" WHERE l.status='approved'", args=[];
  if(q){sql+=' AND (l.title LIKE ? OR l.description LIKE ?)';args.push('%'+q+'%','%'+q+'%');}
  if(category){sql+=' AND l.category=?';args.push(category);}
  sql += sort==='price_asc'?' ORDER BY l.price ASC':sort==='price_desc'?' ORDER BY l.price DESC':sort==='popular'?' ORDER BY l.views DESC':' ORDER BY l.created_at DESC';
  res.json({listings:db.prepare(sql).all(...args)});
});
app.get('/api/listings/:id',(req,res)=>{
  const l=db.prepare(listingQuery+" WHERE l.id=? AND l.status='approved'").get(req.params.id);
  if(!l)return res.status(404).json({error:'Материал не найден.'});
  db.prepare('UPDATE listings SET views=views+1 WHERE id=?').run(l.id);
  const reviews=db.prepare('SELECT r.*,u.name AS author_name FROM reviews r JOIN users u ON u.id=r.author_id WHERE r.listing_id=? ORDER BY r.created_at DESC').all(l.id);
  res.json({listing:l,reviews});
});
const maxMb=Math.max(1,Math.min(100,Number(process.env.MAX_FILE_MB)||30));
const storage=multer.diskStorage({
 destination:(req,file,cb)=>cb(null,UPLOADS),
 filename:(req,file,cb)=>cb(null,Date.now()+'-'+Math.random().toString(36).slice(2)+path.extname(file.originalname).toLowerCase())
});
const upload=multer({storage,limits:{fileSize:maxMb*1024*1024},fileFilter:(req,file,cb)=>{
 const ext=path.extname(file.originalname).toLowerCase();
 cb(null,['.pdf','.ppt','.pptx','.doc','.docx','.zip','.png','.jpg','.jpeg'].includes(ext));
}});
app.post('/api/listings',auth,(req,res)=>{
 upload.single('file')(req,res,err=>{
  if(err)return res.status(400).json({error:err.code==='LIMIT_FILE_SIZE'?`Файл слишком большой (лимит ${maxMb} МБ).`:'Разрешены PDF, PPT/PPTX, DOC/DOCX, ZIP и изображения.'});
  const {title,description,category,price}=req.body;
  const p=Number(price);
  if(!title?.trim()||!description?.trim()||!category||!Number.isFinite(p)||p<0){
    if(req.file)fs.unlinkSync(req.file.path);
    return res.status(400).json({error:'Заполните название, описание, категорию и корректную цену.'});
  }
  const info=db.prepare('INSERT INTO listings(user_id,title,description,category,price,file_name,original_name) VALUES(?,?,?,?,?,?,?)')
    .run(req.session.userId,title.trim().slice(0,100),description.trim().slice(0,4000),category,p,req.file?.filename||null,req.file?.originalname||null);
  res.json({id:info.lastInsertRowid,message:'Материал отправлен на модерацию.'});
 });
});
app.get('/api/my/listings',auth,(req,res)=>res.json({listings:db.prepare(listingQuery+' WHERE l.user_id=? ORDER BY l.created_at DESC').all(req.session.userId)}));
app.get('/api/favorites',auth,(req,res)=>res.json({listings:db.prepare(listingQuery+' JOIN favorites f ON f.listing_id=l.id WHERE f.user_id=? ORDER BY l.created_at DESC').all(req.session.userId)}));
app.post('/api/favorites/:id',auth,(req,res)=>{
 const exists=db.prepare('SELECT 1 FROM favorites WHERE user_id=? AND listing_id=?').get(req.session.userId,req.params.id);
 if(exists)db.prepare('DELETE FROM favorites WHERE user_id=? AND listing_id=?').run(req.session.userId,req.params.id);
 else db.prepare('INSERT OR IGNORE INTO favorites(user_id,listing_id) VALUES(?,?)').run(req.session.userId,req.params.id);
 res.json({saved:!exists});
});
app.get('/api/sellers/:id',(req,res)=>{
 const seller=db.prepare('SELECT id,name,bio,created_at FROM users WHERE id=?').get(req.params.id);
 if(!seller)return res.status(404).json({error:'Продавец не найден.'});
 res.json({seller, listings:db.prepare(listingQuery+" WHERE l.user_id=? AND l.status='approved' ORDER BY l.created_at DESC").all(req.params.id),
 reviews:db.prepare('SELECT r.*,u.name AS author_name FROM reviews r JOIN users u ON u.id=r.author_id WHERE r.seller_id=? ORDER BY r.created_at DESC').all(req.params.id)});
});
app.post('/api/reviews',auth,(req,res)=>{
 const id=Number(req.body.listing_id),rating=Number(req.body.rating),body=String(req.body.body||'').trim();
 const l=db.prepare("SELECT * FROM listings WHERE id=? AND status='approved'").get(id);
 if(!l||l.user_id===req.session.userId||rating<1||rating>5||!body)return res.status(400).json({error:'Проверьте данные отзыва.'});
 db.prepare('INSERT INTO reviews(listing_id,author_id,seller_id,rating,body) VALUES(?,?,?,?,?)').run(id,req.session.userId,l.user_id,rating,body.slice(0,1000));
 res.json({ok:true});
});
app.get('/api/messages',auth,(req,res)=>{
 const rows=db.prepare(`SELECT m.*,a.name sender_name,b.name receiver_name,l.title listing_title FROM messages m JOIN users a ON a.id=m.sender_id JOIN users b ON b.id=m.receiver_id LEFT JOIN listings l ON l.id=m.listing_id WHERE m.sender_id=? OR m.receiver_id=? ORDER BY m.created_at DESC`).all(req.session.userId,req.session.userId);
 res.json({messages:rows});
});
app.post('/api/messages',auth,(req,res)=>{
 const receiver=Number(req.body.receiver_id),body=String(req.body.body||'').trim(),listing=Number(req.body.listing_id)||null;
 if(!db.prepare('SELECT id FROM users WHERE id=?').get(receiver)||receiver===req.session.userId||!body)return res.status(400).json({error:'Некорректное сообщение.'});
 db.prepare('INSERT INTO messages(sender_id,receiver_id,listing_id,body) VALUES(?,?,?,?)').run(req.session.userId,receiver,listing,body.slice(0,2000));
 res.json({ok:true});
});
app.get('/api/admin/listings',auth,admin,(req,res)=>res.json({listings:db.prepare(listingQuery+" WHERE l.status='pending' ORDER BY l.created_at ASC").all()}));
app.patch('/api/admin/listings/:id',auth,admin,(req,res)=>{
 const status=req.body.status;
 if(!['approved','rejected'].includes(status))return res.status(400).json({error:'Некорректный статус.'});
 db.prepare('UPDATE listings SET status=? WHERE id=?').run(status,req.params.id);res.json({ok:true});
});
app.get('/api/admin/stats',auth,admin,(req,res)=>res.json({
 users:db.prepare('SELECT COUNT(*) n FROM users').get().n,
 listings:db.prepare('SELECT COUNT(*) n FROM listings').get().n,
 pending:db.prepare("SELECT COUNT(*) n FROM listings WHERE status='pending'").get().n,
 approved:db.prepare("SELECT COUNT(*) n FROM listings WHERE status='approved'").get().n
}));
app.get('/api/download/:id',auth,(req,res)=>{
 const l=db.prepare("SELECT * FROM listings WHERE id=? AND status='approved'").get(req.params.id);
 if(!l||!l.file_name)return res.status(404).json({error:'Файл недоступен.'});
 res.download(path.join(UPLOADS,l.file_name),l.original_name||'material');
});
app.get('*',(req,res)=>res.sendFile(path.join(ROOT,'public','index.html')));
app.listen(PORT,()=>console.log(`DIGI MARKET is running on http://localhost:${PORT}`));
