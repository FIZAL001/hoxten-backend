
const crypto = require("crypto");
const admin = require("firebase-admin");

const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_USER = process.env.ADMIN_USER || "admin";
const ADMIN_PASS = process.env.ADMIN_PASS;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET harus minimal 32 karakter");
}

if (!process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
  throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON belum diatur");
}

if (!admin.apps.length) {
  const serviceAccount = JSON.parse(
    process.env.FIREBASE_SERVICE_ACCOUNT_JSON
  );

  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount)
  });
}

const db = admin.firestore();
const users = db.collection("users");
const servers = db.collection("servers");
const pending = db.collection("pending");

function response(res, status, data) {
  return res.status(status).json(data);
}

function makeId() {
  return crypto.randomUUID();
}

function userDocId(username) {
  return "u_" + crypto
    .createHash("sha256")
    .update(username.toLowerCase())
    .digest("hex");
}

function hashPassword(
  password,
  salt = crypto.randomBytes(16).toString("hex")
) {
  return {
    salt,
    hash: crypto.scryptSync(password, salt, 64).toString("hex")
  };
}

function checkPassword(password, user) {
  try {
    const a = crypto.scryptSync(password, user.salt, 64);
    const b = Buffer.from(user.hash, "hex");

    return a.length === b.length &&
      crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function createToken(user, uid) {
  const header = Buffer.from(
    JSON.stringify({ alg: "HS256", typ: "JWT" })
  ).toString("base64url");

  const payload = Buffer.from(JSON.stringify({
    id: user.id,
    uid,
    username: user.username,
    role: user.role,
    exp: Math.floor(Date.now() / 1000) + 3600
  })).toString("base64url");

  const input = header + "." + payload;

  const signature = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(input)
    .digest("base64url");

  return input + "." + signature;
}

async function verifyToken(req) {
  try {
    const auth = req.headers.authorization || "";
    const token = auth.startsWith("Bearer ")
      ? auth.slice(7)
      : "";

    if (!token) return null;

    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const input = parts[0] + "." + parts[1];

    const expected = crypto
      .createHmac("sha256", JWT_SECRET)
      .update(input)
      .digest();

    const actual = Buffer.from(parts[2], "base64url");

    if (
      expected.length !== actual.length ||
      !crypto.timingSafeEqual(expected, actual)
    ) {
      return null;
    }

    const payload = JSON.parse(
      Buffer.from(parts[1], "base64url").toString()
    );

    if (!payload.exp || payload.exp < Date.now() / 1000) {
      return null;
    }

    let snap;

    if (payload.uid) {
      snap = await users.doc(payload.uid).get();
    } else {
      const result = await users
        .where("id", "==", payload.id)
        .limit(1)
        .get();

      snap = result.empty ? null : result.docs[0];
    }

    if (!snap || !snap.exists) return null;

    const user = snap.data();

    if (user.active === false) return null;

    return { ...user, _docId: snap.id };
  } catch {
    return null;
  }
}

async function ensureAdmin() {
  if (!ADMIN_PASS || ADMIN_PASS.length < 12) {
    throw new Error("ADMIN_PASS harus minimal 12 karakter");
  }

  const username = ADMIN_USER.trim();
  const docId = userDocId(username);
  const ref = users.doc(docId);

  await db.runTransaction(async transaction => {
    const snap = await transaction.get(ref);

    if (!snap.exists) {
      const p = hashPassword(ADMIN_PASS);

      transaction.create(ref, {
        id: makeId(),
        username,
        usernameLower: username.toLowerCase(),
        salt: p.salt,
        hash: p.hash,
        role: "admin",
        active: true,
        createdAt: new Date().toISOString()
      });
    }
  });
}

async function readBody(req) {
  if (req.body && typeof req.body === "object") {
    return req.body;
  }

  let raw = "";

  for await (const chunk of req) {
    raw += chunk;

    if (raw.length > 65536) {
      throw new Error("Request terlalu besar");
    }
  }

  return raw ? JSON.parse(raw) : {};
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");

  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization"
  );
  res.setHeader(
    "Access-Control-Allow-Methods",
    "GET, POST, DELETE, OPTIONS"
  );

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  const method = req.method;

  // Ambil path asli dari rewrite Vercel.
  const queryPath = req.query?.path;

  const originalPath = typeof queryPath === "string"
    ? "/" + queryPath.replace(/^\/+/, "")
    : new URL(
        req.url,
        "https://backend.invalid"
      ).pathname;

  const path = originalPath.replace(/\/+$/, "") || "/";

  try {
    if (method === "GET" && path === "/health") {
      return response(res, 200, {
        success: true,
        service: "Hoxten Backend",
        status: "online"
      });
    }

    await ensureAdmin();

    // REGISTER
    if (method === "POST" && path === "/register") {
      const b = await readBody(req);
      const username = String(b.username || "").trim();

      if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) {
        return response(res, 400, {
          success: false,
          message: "Username tidak valid"
        });
      }

      if (
        typeof b.password !== "string" ||
        b.password.length < 10 ||
        b.password.length > 128
      ) {
        return response(res, 400, {
          success: false,
          message: "Password minimal 10 karakter"
        });
      }

      const ref = users.doc(userDocId(username));
      const p = hashPassword(b.password);

      const result = await db.runTransaction(async transaction => {
        const existing = await transaction.get(ref);

        if (existing.exists) return false;

        transaction.create(ref, {
          id: makeId(),
          username,
          usernameLower: username.toLowerCase(),
          salt: p.salt,
          hash: p.hash,
          role: "user",
          active: true,
          createdAt: new Date().toISOString()
        });

        return true;
      });

      if (!result) {
        return response(res, 409, {
          success: false,
          message: "Username sudah digunakan"
        });
      }

      return response(res, 201, {
        success: true,
        message: "Registrasi berhasil"
      });
    }

    // LOGIN
    if (method === "POST" && path === "/login") {
      const b = await readBody(req);
      const username = String(b.username || "").trim();
      const snap = await users.doc(userDocId(username)).get();

      if (!snap.exists) {
        return response(res, 401, {
          success: false,
          message: "Username atau password salah"
        });
      }

      const user = snap.data();

      if (
        user.active === false ||
        typeof b.password !== "string" ||
        !checkPassword(b.password, user)
      ) {
        return response(res, 401, {
          success: false,
          message: "Username atau password salah"
        });
      }

      return response(res, 200, {
        success: true,
        token: createToken(user, snap.id),
        user: {
          id: user.id,
          username: user.username,
          role: user.role
        }
      });
    }

    // VALIDATE TOKEN
    if (method === "POST" && path === "/validate") {
      const b = await readBody(req);
      const token = b.token;

      const fakeReq = {
        headers: {
          authorization: token
            ? "Bearer " + token
            : req.headers.authorization || ""
        }
      };

      const user = await verifyToken(fakeReq);

      return response(res, user ? 200 : 401, {
        success: !!user,
        valid: !!user
      });
    }

    // PROFILE
    if (method === "GET" && path === "/me") {
      const user = await verifyToken(req);

      if (!user) {
        return response(res, 401, {
          success: false,
          message: "Token tidak valid"
        });
      }

      return response(res, 200, {
        success: true,
        user: {
          id: user.id,
          username: user.username,
          role: user.role
        }
      });
    }

    // CHANGE PASSWORD
    if (method === "POST" && path === "/changepass") {
      const user = await verifyToken(req);

      if (!user) {
        return response(res, 401, {
          success: false,
          message: "Token tidak valid"
        });
      }

      const b = await readBody(req);

      if (!checkPassword(b.currentPassword || "", user)) {
        return response(res, 401, {
          success: false,
          message: "Password lama salah"
        });
      }

      if (
        typeof b.newPassword !== "string" ||
        b.newPassword.length < 10 ||
        b.newPassword.length > 128
      ) {
        return response(res, 400, {
          success: false,
          message: "Password baru tidak valid"
        });
      }

      const p = hashPassword(b.newPassword);

      await users.doc(user._docId).update({
        salt: p.salt,
        hash: p.hash
      });

      return response(res, 200, {
        success: true,
        message: "Password berhasil diubah"
      });
    }

    // SERVER LIST
    if (method === "GET" && path === "/servers") {
      const snap = await servers.get();

      return response(res, 200, {
        success: true,
        servers: snap.docs.map(doc => doc.data())
      });
    }

    // ADD SERVER - ADMIN
    if (method === "POST" && path === "/addServer") {
      const user = await verifyToken(req);

      if (!user || user.role !== "admin") {
        return response(res, 403, { success: false });
      }

      const b = await readBody(req);
      const port = Number(b.port);

      if (
        typeof b.name !== "string" ||
        !b.name.trim() ||
        typeof b.host !== "string" ||
        !/^[a-zA-Z0-9.-]+$/.test(b.host) ||
        !Number.isInteger(port) ||
        port < 1 ||
        port > 65535
      ) {
        return response(res, 400, {
          success: false,
          message: "Data server tidak valid"
        });
      }

      const item = {
        id: makeId(),
        name: b.name.trim(),
        host: b.host,
        port
      };

      await servers.doc(item.id).set(item);

      return response(res, 201, {
        success: true,
        server: item
      });
    }

    // DELETE SERVER - ADMIN
    if (method === "DELETE" && path.startsWith("/delServer/")) {
      const user = await verifyToken(req);

      if (!user || user.role !== "admin") {
        return response(res, 403, { success: false });
      }

      const serverId = decodeURIComponent(path.split("/").pop());
      const ref = servers.doc(serverId);
      const snap = await ref.get();

      if (!snap.exists) {
        return response(res, 404, {
          success: false,
          message: "Server tidak ditemukan"
        });
      }

      await ref.delete();

      return response(res, 200, {
        success: true,
        message: "Server dihapus"
      });
    }

    // SUBMIT PENDING
    if (method === "POST" && path === "/submitPending") {
      const user = await verifyToken(req);

      if (!user) {
        return response(res, 401, {
          success: false,
          message: "Token tidak valid"
        });
      }

      const b = await readBody(req);

      const item = {
        id: makeId(),
        userId: user.id,
        note: String(b.note || "").slice(0, 1000),
        status: "pending",
        createdAt: new Date().toISOString()
      };

      await pending.doc(item.id).set(item);

      return response(res, 201, {
        success: true,
        pendingId: item.id
      });
    }

    // USERS - ADMIN
    if (method === "GET" && path === "/admin/users") {
      const user = await verifyToken(req);

      if (!user || user.role !== "admin") {
        return response(res, 403, { success: false });
      }

      const snap = await users.get();

      return response(res, 200, {
        success: true,
        users: snap.docs.map(doc => {
          const u = doc.data();

          return {
            id: u.id,
            username: u.username,
            role: u.role,
            active: u.active
          };
        })
      });
    }

    // PENDING - ADMIN
    if (method === "GET" && path === "/admin/pending") {
      const user = await verifyToken(req);

      if (!user || user.role !== "admin") {
        return response(res, 403, { success: false });
      }

      const snap = await pending.get();

      return response(res, 200, {
        success: true,
        pending: snap.docs.map(doc => doc.data())
      });
    }

    return response(res, 404, {
      success: false,
      message: "Endpoint tidak ditemukan"
    });

  } catch (error) {
    console.error("API error:", error.message);

    return response(res, 400, {
      success: false,
      message: "Request tidak valid atau konfigurasi backend belum lengkap"
    });
  }
};
ccess: false,
          message: "Data server tidak valid"
        });
      }

      const item = {
        id: makeId(),
        name: b.name.trim(),
        host: b.host,
        port
      };

      await servers.doc(item.id).set(item);

      return response(res, 201, {
        success: true,
        server: item
      });
    }

    // DELETE SERVER - ADMIN
    if (method === "DELETE" && path.startsWith("/delServer/")) {
      const user = await verifyToken(req);

      if (!user || user.role !== "admin") {
        return response(res, 403, { success: false });
      }

      const serverId = decodeURIComponent(path.split("/").pop());
      const ref = servers.doc(serverId);
      const snap = await ref.get();

      if (!snap.exists) {
        return response(res, 404, {
          success: false,
          message: "Server tidak ditemukan"
        });
      }

      await ref.delete();

      return response(res, 200, {
        success: true,
        message: "Server dihapus"
      });
    }

    // SUBMIT PENDING
    if (method === "POST" && path === "/submitPending") {
      const user = await verifyToken(req);

      if (!user) {
        return response(res, 401, { success: false });
      }

      const b = await readBody(req);
      const item = {
        id: makeId(),
        userId: user.id,
        note: String(b.note || "").slice(0, 1000),
        status: "pending",
        createdAt: new Date().toISOString()
      };

      await pending.doc(item.id).set(item);

      return response(res, 201, {
        success: true,
        pendingId: item.id
      });
    }

    // USERS - ADMIN
    if (method === "GET" && path === "/admin/users") {
      const user = await verifyToken(req);

      if (!user || user.role !== "admin") {
        return response(res, 403, { success: false });
      }

      const snap = await users.get();

      return response(res, 200, {
        success: true,
        users: snap.docs.map(doc => {
          const u = doc.data();

          return {
            id: u.id,
            username: u.username,
            role: u.role,
            active: u.active
          };
        })
      });
    }

    // PENDING - ADMIN
    if (method === "GET" && path === "/admin/pending") {
      const user = await verifyToken(req);

      if (!user || user.role !== "admin") {
        return response(res, 403, { success: false });
      }

      const snap = await pending.get();

      return response(res, 200, {
        success: true,
        pending: snap.docs.map(doc => doc.data())
      });
    }

    return response(res, 404, {
      success: false,
      message: "Endpoint tidak ditemukan"
    });

  } catch (error) {
    console.error("API error:", error.message);

    return response(res, 400, {
      success: false,
      message: "Request tidak valid atau konfigurasi backend belum lengkap"
    });
  }
};
