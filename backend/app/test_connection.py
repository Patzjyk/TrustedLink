from backend.app.database.connection import engine

try:
    with engine.connect() as connection:
        print("Successfully connected to PostgreSQL!")
except Exception as error:
    print(f"Database connection failed: {error}")