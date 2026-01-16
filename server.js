import express from "express";
import fs from "fs";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import cors from "cors";

const app = express();
app.use(cors());
app.use(express.json());

const DB_FILE = "./db.json";
const SECRET = process.env.SECRET || "SECRET_KEY";

/* ===== DB ===== */
const loadDB = () => JSON.parse(fs.readFileSync(DB_FILE,"utf8"));
const saveDB = (d) => fs.writeFileSync(DB_FILE,JSON.stringify(d,null,2));

/* ===== AUTH ===== */
function auth(req,res,next){
 const token=req.headers.authorization?.split(" ")[1];
 if(!token) return res.sendStatus(401);
 try{
  req.user=jwt.verify(token,SECRET);
  next();
 }catch{res.sendStatus(403);}
}
function admin(req,res,next){
 if(req.user.role!=="ADMIN") return res.sendStatus(403);
 next();
}

/* ===== LOGIN ===== */
app.post("/login",async(req,res)=>{
 const {user,pass}=req.body;
 const db=loadDB();
 const u=db.users.find(x=>x.user===user);
 if(!u) return res.json({error:"Sai tài khoản"});
 if(u.banned) return res.json({error:"Tài khoản bị khóa"});
 if(!await bcrypt.compare(pass,u.pass))
  return res.json({error:"Sai mật khẩu"});

 const token=jwt.sign(
  {user:u.user,role:u.role},
  SECRET,{expiresIn:"2h"}
 );

 res.json({token,score:u.score});
});

/* ===== REGISTER ===== */
app.post("/register",async(req,res)=>{
 const db=loadDB();
 const {user,pass}=req.body;
 if(db.users.some(x=>x.user===user))
  return res.json({error:"User tồn tại"});
 db.users.push({
  user,
  pass:await bcrypt.hash(pass,10),
  score:0,
  role:"USER",
  banned:false
 });
 saveDB(db);
 res.json({ok:true});
});

/* ===== SAVE SCORE ===== */
app.post("/saveScore",auth,(req,res)=>{
 const db=loadDB();
 const u=db.users.find(x=>x.user===req.user.user);
 if(u){
  u.score=Math.max(u.score,req.body.score);
  saveDB(db);
 }
 res.json({ok:true});
});

/* ===== ADMIN ===== */
app.get("/admin/users",auth,admin,(req,res)=>{
 res.json(loadDB().users);
});

app.post("/admin/buff",auth,admin,(req,res)=>{
 const db=loadDB();
 const u=db.users.find(x=>x.user===req.body.user);
 if(!u) return res.sendStatus(404);
 u.score+=req.body.amount;
 saveDB(db);
 res.json({ok:true});
});

app.post("/admin/ban",auth,admin,(req,res)=>{
 const db=loadDB();
 const u=db.users.find(x=>x.user===req.body.user);
 if(!u) return res.sendStatus(404);
 u.banned=true;
 saveDB(db);
 res.json({ok:true});
});

app.listen(process.env.PORT||3000,()=>{
 console.log("SERVER RUNNING");
});
