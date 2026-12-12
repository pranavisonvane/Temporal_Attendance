import sqlite3

conn = sqlite3.connect('data/attendance.db')
conn.execute('DELETE FROM students')

students = [
    ('STU027', 'Siddhi', '27', 'siddhi_secret_27'),
    ('STU001', 'Atharva', '01', 'atharva_01'),
    ('STU002', 'Indira', '02', 'indira_02'),
    ('STU003', 'Pranavi', '03', 'pranavi_03'),
    ('STU004', 'Gauri', '04', 'gauri_04'),
    ('STU005', 'Aalok', '05', 'aalok_05'),
    ('STU006', 'Jiya', '06', 'jiya_06'),
    ('STU007', 'Aaditi', '07', 'aaditi_07'),
    ('STU008', 'Prajwal', '08', 'prajwal_08'),
    ('STU009', 'Vaishnavi', '09', 'vaishnavi_09'),
    ('STU010', 'Sarthak', '10', 'sarthak_10'),
    ('STU011', 'Manasvi', '11', 'manasvi_11'),
]

conn.executemany(
    'INSERT INTO students (student_id, full_name, roll_number, secret_key) VALUES (?, ?, ?, ?)',
    students
)
conn.commit()
print("Total registered students:", conn.execute("SELECT COUNT(*) FROM students").fetchone()[0])
for r in conn.execute("SELECT student_id, full_name, roll_number, secret_key FROM students"):
    print(r)
conn.close()
