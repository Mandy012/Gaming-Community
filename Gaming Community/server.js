const express = require('express');
const path = require('path');
const bcrypt = require('bcrypt');
const session = require('express-session');
const { Pool } = require('pg');

const app = express();

/* =========================
   DATABASE
========================= */

const pool = new Pool({

  user: 'postgres',

  host: 'localhost',

  database: 'gamingcommunity',

  password: 'postgres',

  port: 5432,

});

/* =========================
   MIDDLEWARE
========================= */

app.use(express.urlencoded({
  extended: true
}));

app.use(express.json({

  limit: '50mb'

}));

app.use(session({

  secret: 'gamingcommunitysecret',

  resave: false,

  saveUninitialized: false

}));

/* =========================
   STATIC FILES
========================= */

app.use(express.static(
  path.join(__dirname, 'public')
));

/* =========================
   DEFAULT ROUTE
========================= */

app.get('/', (req, res) => {

  res.sendFile(
    path.join(
      __dirname,
      'public',
      'index.html'
    )
  );

});

/* =========================
   REGISTER
========================= */

app.post('/register', async (req, res) => {

  try {

    const {

      fullname,
      username,
      email,
      password

    } = req.body;

    /* =========================
       GENRES
    ========================= */

    let genres =
    req.body.genres || [];

    if (!Array.isArray(genres)) {

      genres = [genres];

    }

    /* =========================
       CHECK USERNAME
    ========================= */

    const existingUsername =
    await pool.query(

      `
      SELECT * FROM users
      WHERE username = $1
      `,

      [username]

    );

    if(existingUsername.rows.length > 0){

      return res.send(
        'Username Already Exists'
      );

    }

    /* =========================
       CHECK EMAIL
    ========================= */

    const existingEmail =
    await pool.query(

      `
      SELECT * FROM users
      WHERE email = $1
      `,

      [email]

    );

    if(existingEmail.rows.length > 0){

      return res.send(
        'Email Already Exists'
      );

    }

    /* =========================
       HASH PASSWORD
    ========================= */

    const hashedPassword =
    await bcrypt.hash(password, 10);

    /* =========================
       INSERT USER
    ========================= */

    await pool.query(

      `
      INSERT INTO users
      (
        fullname,
        username,
        email,
        password,
        favorite_genres
      )

      VALUES($1,$2,$3,$4,$5)
      `,

      [
        fullname,
        username,
        email,
        hashedPassword,
        genres
      ]

    );

    console.log(
      'User Registered Successfully'
    );

    res.redirect('/login.html');

  }

  catch (err) {

    console.log(err);

    res.send(err.message);

  }

});

/* =========================
   LOGIN
========================= */

app.post('/login', async (req, res) => {

  try {

    const {

      login,
      password

    } = req.body;

    /* =========================
       FIND USER
    ========================= */

    const result =
    await pool.query(

      `
      SELECT * FROM users

      WHERE email = $1

      OR username = $1
      `,

      [login]

    );

    /* =========================
       USER NOT FOUND
    ========================= */

    if (result.rows.length === 0) {

      return res.send(
        'User Not Found'
      );

    }

    const user =
    result.rows[0];

    /* =========================
       PASSWORD CHECK
    ========================= */

    const validPassword =
    await bcrypt.compare(
      password,
      user.password
    );

    if (!validPassword) {

      return res.send(
        'Incorrect Password'
      );

    }

    /* =========================
       SAVE SESSION
    ========================= */

    req.session.user = {

      id: user.id,

      fullname: user.fullname,

      username: user.username,

      email: user.email,

      genres: user.favorite_genres,

      profile_picture:
      user.profile_picture,

      created_at:
      user.created_at

    };

    console.log(
      'Logged In:',
      user.username
    );

    res.redirect('/homepage.html');

  }

  catch (err) {

    console.log(err);

    res.send('Login Failed');

  }

});

/* =========================
   CURRENT USER
========================= */

app.get('/current-user', (req, res) => {

  if (req.session.user) {

    res.json(
      req.session.user
    );

  }

  else {

    res.json(null);

  }

});

/* =========================
   UPDATE PROFILE
========================= */

app.put(
  '/update-profile',
  async (req, res) => {

    try {

      /* =========================
         CHECK SESSION
      ========================= */

      if(!req.session.user){

        return res.json({

          success:false,

          message:'Not Logged In'

        });

      }

      const userId =
      req.session.user.id;

      const {

        fullname,
        username,
        profile_picture

      } = req.body;

      /* =========================
         USERNAME CHECK
      ========================= */

      if(username){

        const existingUser =
        await pool.query(

          `
          SELECT * FROM users

          WHERE username = $1

          AND id != $2
          `,

          [
            username,
            userId
          ]

        );

        if(existingUser.rows.length > 0){

          return res.json({

            success:false,

            message:
            'Username Already Taken'

          });

        }

      }

      /* =========================
         UPDATE USER
      ========================= */

      const updatedUser =
      await pool.query(

        `
        UPDATE users

        SET

        fullname =
        COALESCE($1, fullname),

        username =
        COALESCE($2, username),

        profile_picture =
        COALESCE($3, profile_picture)

        WHERE id = $4

        RETURNING *
        `,

        [

          fullname || null,

          username || null,

          profile_picture || null,

          userId

        ]

      );

      /* =========================
         UPDATE SESSION
      ========================= */

      req.session.user = {

        id:
        updatedUser.rows[0].id,

        fullname:
        updatedUser.rows[0].fullname,

        username:
        updatedUser.rows[0].username,

        email:
        updatedUser.rows[0].email,

        genres:
        updatedUser.rows[0]
        .favorite_genres,

        profile_picture:
        updatedUser.rows[0]
        .profile_picture,

        created_at:
        updatedUser.rows[0]
        .created_at

      };

      /* =========================
         RESPONSE
      ========================= */

      res.json({

        success:true,

        user:req.session.user

      });

    }

    catch(err){

      console.log(err);

      res.json({

        success:false,

        message:'Update Failed'

      });

    }

});

/* =========================
   LOGOUT
========================= */

app.get('/logout', (req, res) => {

  req.session.destroy((err) => {

    if(err){

      console.log(err);

      return res.send(
        'Logout Failed'
      );

    }

    /* =========================
       CLEAR COOKIE
    ========================= */

    res.clearCookie(
      'connect.sid'
    );

    /* =========================
       REDIRECT
    ========================= */

    res.redirect('/index.html');

  });

});

app.get('/tournaments', async (req, res) => {

  try {

    const result = await pool.query(`
      SELECT * FROM tournaments
      ORDER BY id DESC
    `);

    res.json(result.rows);

  } catch (err) {

    console.error(err);
    res.status(500).json({
      error: 'Failed to fetch tournaments'
    });

  }

});

app.post('/join-tournament', async (req, res) => {

  try {

    if (!req.session.user) {
      return res.status(401).json({
        error: 'Unauthorized'
      });
    }

    const userId = req.session.user.id;
    const { tournamentId } = req.body;

    // CHECK IF ALREADY JOINED
    const existing = await pool.query(`
      SELECT * FROM joined_tournaments
      WHERE user_id = $1
      AND tournament_id = $2
    `,
    [userId, tournamentId]);

    if (existing.rows.length > 0) {
      return res.json({
        success: false,
        message: 'Already joined'
      });
    }

    await pool.query(`
      INSERT INTO joined_tournaments
      (user_id, tournament_id)

      VALUES ($1, $2)
    `,
    [userId, tournamentId]);

    res.json({
      success: true
    });

  } catch (err) {

    console.error(err);

    res.status(500).json({
      error: 'Failed to join tournament'
    });

  }

});

app.get('/my-tournaments', async (req, res) => {

  try {

    if (!req.session.user) {
      return res.status(401).json({
        error: 'Unauthorized'
      });
    }

    const userId = req.session.user.id;

    const result = await pool.query(`
      SELECT t.*
      FROM joined_tournaments jt

      JOIN tournaments t
      ON jt.tournament_id = t.id

      WHERE jt.user_id = $1
    `,
    [userId]);

    res.json(result.rows);

  } catch (err) {

    console.error(err);

    res.status(500).json({
      error: 'Failed'
    });

  }

});

/* =========================
   SERVER
========================= */

app.listen(3000, () => {

  console.log(
    'Server running on http://localhost:3000'
  );

});