\# 🔐 HealthChain
### Secure Blockchain-Based Healthcare Management System

A blockchain-based healthcare application designed to protect medical records through encryption, digital signatures, role-based access control and blockchain-based integrity verification.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Flask-000000?style=for-the-badge&logo=flask" alt="Flask">
  <img src="https://img.shields.io/badge/MySQL-4479A1?style=for-the-badge&logo=mysql&logoColor=white" alt="MySQL">
  <img src="https://img.shields.io/badge/Blockchain-2563EB?style=for-the-badge" alt="Blockchain">
  <img src="https://img.shields.io/badge/Cryptography-008577?style=for-the-badge" alt="Cryptography">
</p>

---

## ✨ Features

- 🔑 **Secure Authentication:** Role-based access for patients, doctors and administrators.
- 🏥 **Patient Management:** Patients can manage healthcare access permissions.
- 👨‍⚕️ **Doctor Module:** Doctors can upload and access authorized medical records.
- 🔒 **Data Encryption:** Protects sensitive healthcare information using Fernet encryption.
- ✍️ **Digital Signatures:** RSA-based verification of record authenticity.
- ⛓️ **Blockchain Integrity:** Custom blockchain maintains medical record integrity.
- 📊 **Admin Dashboard:** Administrative monitoring and blockchain exploration.
- 🔗 **Ethereum Integration:** Optional integration with Ganache for blockchain anchoring.

## 🛠️ Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Database | MySQL |
| Blockchain | Custom Blockchain |
| Encryption | Fernet (AES) |
| Digital Signatures | RSA |
| Hashing | SHA-256 |
| Smart Contract Testing | Ganache |
| Frontend | HTML, CSS, JavaScript |

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[User Authentication] --> B{User Role}
    B --> C[Patient Module]
    B --> D[Doctor Module]
    B --> E[Admin Module]
    C --> F[Access Permission Management]
    D --> G[Medical Record Upload]
    F --> G
    G --> H[Encryption and Digital Signature]
    H --> I[Custom Blockchain]
    I --> J[Integrity Verification]
    J --> K[Admin Dashboard]
```

## 📁 Project Structure

```text
HealthChain-Secure-Healthcare/
├── app.py
├── blockchain.py
├── ethereum_anchor.py
├── security.py
├── requirements.txt
├── .env.example
├── .gitignore
├── templates/
├── static/
└── README.md
```

## 🚀 Installation and Setup

### Prerequisites

- Python 3.10+
- MySQL Server
- Git
- Ganache (optional, for Ethereum integration)

### 1. Clone the Repository

```bash
git clone https://github.com/VaishnaviSuresh57/HealthChain-Secure-Healthcare.git
cd HealthChain-Secure-Healthcare
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

Activate on Windows:

```powershell
venv\Scripts\activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure the Database

- Install and start MySQL.
- Create the database named `healthchain` if the application does not create it automatically.
- Copy `.env.example` to `.env`.
- Configure database connection details and required secrets.

**Important:** Never upload `.env`, encryption keys or real patient records to GitHub.

### 5. Run the Application

```bash
python app.py
```

Open:

```text
http://127.0.0.1:5000
```

## 🔐 Security Implementation

| Security Layer | Purpose |
|---|---|
| SHA-256 | Password hashing |
| Fernet | Sensitive record encryption |
| RSA | Digital signature generation and verification |
| Blockchain | Record integrity verification |
| Role-Based Access | Controlled access to healthcare records |

## 🖥️ Application Screenshots

### 🔐 Login Page

![HealthChain Login](Login.png)

### 🧑‍⚕️ Patient Dashboard

![Patient Dashboard](patient_dashboard.png)

### 👨‍⚕️ Doctor Dashboard

![Doctor Dashboard](doctor_dashboard.png)

### 📊 Admin Dashboard

![Admin Dashboard](admin_dashboard.png)

## 🔒 Security Considerations

- Encrypt sensitive medical data.
- Verify digital signatures and blockchain integrity.
- Enforce authorization checks for protected operations.
- Keep secret keys and database credentials outside the public repository.
- Use HTTPS and secure configuration for production deployment.

## 🔮 Future Enhancements

- Improved blockchain interoperability.
- Enhanced healthcare access auditing.
- Cloud-based encrypted record storage.
- Advanced identity and access management.

## 👩‍💻 Developed By

**Vaishnavi S**

Computer Science and Engineering

---

<p align="center">
  <b>Securing Healthcare Through Blockchain and Cryptography 🔐</b>
</p>
