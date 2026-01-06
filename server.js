    const express = require('express');
    const sqlite3 = require('sqlite3').verbose();
    const bcrypt = require('bcryptjs');
    const jwt = require('jsonwebtoken');
    const cors = require('cors');

    const app = express();
    app.use(express.json()); // Permite al servidor entender peticiones con cuerpo JSON.
    app.use(cors());         // Permite peticiones desde cualquier origen (importante para desarrollo).

    // Esta clave secreta es para firmar los tokens. En una app real, debería ser más compleja y guardarse de forma segura.
    const JWT_SECRET = 'este-es-un-secreto-muy-secreto-y-debe-ser-largo';
    const PORT = process.env.PORT || 3000; // El puerto en el que escuchará nuestro servidor.

    // 1. CONEXIÓN CON LA BASE DE DATOS
    // Se conecta a un archivo llamado 'contapp.db'. Si el archivo no existe, SQLite lo creará automáticamente.
    const db = new sqlite3.Database('./contapp.db', (err) => {
        if (err) {
            console.error("Error al abrir la base de datos:", err.message);
        } else {
            console.log('Conectado a la base de datos SQLite.');
            // 2. CREACIÓN DE LA TABLA DE USUARIOS
            // Este comando se ejecuta solo si la tabla 'users' no existe.
            db.run(`CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )`);
        }
    });

    // --- ENDPOINTS DE LA API ---

    // 3. ENDPOINT DE REGISTRO
    app.post('/api/register', async (req, res) => {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({ message: 'Usuario y contraseña son requeridos.' });
        }

        try {
            // Encriptamos la contraseña antes de guardarla.
            const hashedPassword = await bcrypt.hash(password, 10);
            const sql = `INSERT INTO users (username, password) VALUES (?, ?)`;

            db.run(sql, [username, hashedPassword], function(err) {
                if (err) {
                    if (err.message.includes('UNIQUE constraint failed')) {
                        return res.status(409).json({ message: 'El nombre de usuario ya existe.' });
                    }
                    return res.status(500).json({ message: 'Error al registrar el usuario.', error: err.message });
                }
                res.status(201).json({ message: 'Usuario registrado con éxito.', userId: this.lastID });
            });
        } catch (error) {
            res.status(500).json({ message: 'Error en el servidor al hashear la contraseña.' });
        }
    });

    // 4. ENDPOINT DE LOGIN
    app.post('/api/login', (req, res) => {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({ message: 'Usuario y contraseña son requeridos.' });
        }

        const sql = `SELECT * FROM users WHERE username = ?`;
        db.get(sql, [username], async (err, user) => {
            if (err) {
                return res.status(500).json({ message: 'Error en el servidor al buscar el usuario.' });
            }
            if (!user) {
                return res.status(401).json({ message: 'Credenciales inválidas.' }); // Usuario no encontrado
            }

            // Comparamos la contraseña enviada con la encriptada en la base de datos.
            const isMatch = await bcrypt.compare(password, user.password);

            if (!isMatch) {
                return res.status(401).json({ message: 'Credenciales inválidas.' }); // Contraseña incorrecta
            }

            // Si todo es correcto, creamos un token de sesión que expira en 1 hora.
            const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '1h' });

            res.status(200).json({ message: 'Login exitoso.', token: token });
        });
    });

    // 5. INICIAR EL SERVIDOR
    app.listen(PORT, () => {
        console.log(`Servidor corriendo en el puerto ${PORT}`);
        console.log('Esperando peticiones...');
    });
    
