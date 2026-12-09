import os
import mysql.connector
from mysql.connector import Error

DB_HOST = os.environ.get("MYSQL_HOST", "127.0.0.1")
DB_PORT = int(os.environ.get("MYSQL_PORT", "3306"))
DB_USER = os.environ.get("MYSQL_USER", "root")
DB_PASSWORD = os.environ.get("MYSQL_PASSWORD", "mLUeSQL@_19!")
DB_NAME = os.environ.get("MYSQL_DATABASE", "property_management_db")


def create_database_system():
    connection = None
    cursor = None
    try:
        connection = mysql.connector.connect(
            host=DB_HOST,
            port=DB_PORT,
            user=DB_USER,
            password=DB_PASSWORD,
        )

        if connection.is_connected():
            cursor = connection.cursor()
            cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}`;")
            cursor.execute(f"USE `{DB_NAME}`;")
            print(f"Database '{DB_NAME}' created/selected.")

            tables = {
                "users": """
                CREATE TABLE IF NOT EXISTS users (
                    user_id INT AUTO_INCREMENT PRIMARY KEY,
                    user_role VARCHAR(50) NOT NULL DEFAULT 'Tenant',
                    phone_number VARCHAR(20) NOT NULL,
                    email VARCHAR(100) UNIQUE NOT NULL,
                    password VARCHAR(255) NOT NULL
                );
                """,
                "role": """
                CREATE TABLE IF NOT EXISTS role (
                    role_id INT AUTO_INCREMENT PRIMARY KEY,
                    user_id INT NOT NULL,
                    complete_name VARCHAR(150) NOT NULL,
                    emergency_contact VARCHAR(100),
                    phone_number VARCHAR(20),
                    property_name VARCHAR(150),
                    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
                );
                """,
                "rooms": """
                CREATE TABLE IF NOT EXISTS rooms (
                    room_id INT AUTO_INCREMENT PRIMARY KEY,
                    user_id INT,
                    room_number VARCHAR(20) NOT NULL,
                    floor_number INT NOT NULL,
                    capacity INT NOT NULL,
                    monthly_rate DECIMAL(10, 2) NOT NULL,
                    status VARCHAR(50) DEFAULT 'Available',
                    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
                );
                """,
                "lease_contract": """
                CREATE TABLE IF NOT EXISTS lease_contract (
                    contract_id INT AUTO_INCREMENT PRIMARY KEY,
                    user_id INT NOT NULL,
                    room_id INT NOT NULL,
                    security_deposit DECIMAL(10, 2) NOT NULL,
                    start_date DATE NOT NULL,
                    end_date DATE NOT NULL,
                    status VARCHAR(50) DEFAULT 'Active',
                    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
                    FOREIGN KEY (room_id) REFERENCES rooms(room_id) ON DELETE CASCADE
                );
                """,
                "payment": """
                CREATE TABLE IF NOT EXISTS payment (
                    payment_id INT AUTO_INCREMENT PRIMARY KEY,
                    contract_id INT NOT NULL,
                    payment_date DATE NOT NULL,
                    payment_type VARCHAR(50) NOT NULL,
                    payment_method VARCHAR(50) NOT NULL,
                    amount_paid DECIMAL(10, 2) NOT NULL,
                    status VARCHAR(50) DEFAULT 'Paid',
                    FOREIGN KEY (contract_id) REFERENCES lease_contract(contract_id) ON DELETE CASCADE
                );
                """,
                "utility_bill": """
                CREATE TABLE IF NOT EXISTS utility_bill (
                    utility_id INT AUTO_INCREMENT PRIMARY KEY,
                    room_id INT NOT NULL,
                    billing_month VARCHAR(20) NOT NULL,
                    due_date DATE NOT NULL,
                    water_bill_amount DECIMAL(10, 2) DEFAULT 0.00,
                    electricity_bill_amount DECIMAL(10, 2) DEFAULT 0.00,
                    total_utility_amount DECIMAL(10, 2) NOT NULL,
                    status VARCHAR(50) DEFAULT 'Unpaid',
                    FOREIGN KEY (room_id) REFERENCES rooms(room_id) ON DELETE CASCADE
                );
                """,
                "maintenance_request": """
                CREATE TABLE IF NOT EXISTS maintenance_request (
                    request_id INT AUTO_INCREMENT PRIMARY KEY,
                    room_id INT NOT NULL,
                    user_id INT NOT NULL,
                    tenant_id INT,
                    description TEXT NOT NULL,
                    repair_cost DECIMAL(10, 2) DEFAULT 0.00,
                    status VARCHAR(50) DEFAULT 'Pending',
                    FOREIGN KEY (room_id) REFERENCES rooms(room_id) ON DELETE CASCADE,
                    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
                );
                """,
            }

            for table_name, query in tables.items():
                cursor.execute(query)
                print(f"Table '{table_name}' created successfully.")

            connection.commit()

    except Error as e:
        print(f"Error connecting to MySQL: {e}")

    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None and connection.is_connected():
            connection.close()
            print("MySQL connection closed.")


if __name__ == "__main__":
    create_database_system()