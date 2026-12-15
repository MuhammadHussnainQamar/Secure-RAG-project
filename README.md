# 🔐 Secure RAG Application

### A Security-Focused Retrieval-Augmented Generation (RAG) System

## 📌 Project Overview

Secure RAG is a Python-based application designed to provide secure document handling and AI-powered question answering.

The application combines Retrieval-Augmented Generation (RAG) with security mechanisms to protect documents, maintain data integrity, and reduce common security risks associated with AI applications.

It uses Streamlit for its user interface and Ollama for local Large Language Model (LLM) integration.

## 🎯 Key Features

- **User Authentication:** Role-based access for HR and Employee users.
- **Document Encryption:** Protects uploaded documents using Fernet encryption.
- **Integrity Verification:** Uses SHA-256 hashing and HMAC to verify document integrity.
- **Prompt Injection Detection:** Detects and blocks suspicious prompt injection attempts.
- **Data Leakage Prevention (DLP):** Helps prevent sensitive information from being exposed in responses.
- **Role-Based Document Access:** Restricts document access according to user roles.
- **AI-Powered Question Answering:** Allows users to ask questions about uploaded documents.
- **Audit Logging:** Maintains records of application activities.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend development |
| Streamlit | Web interface |
| Ollama | Local LLM integration |
| Llama 3.2 | Language model |
| SQLite | Database |
| Fernet | Document encryption |
| SHA-256 | Integrity verification |
| HMAC | Message authentication |
| PDF / TXT | Document processing |

## 🔒 Security Mechanisms

### 1. Document Encryption
Uploaded documents are encrypted using Fernet to protect their contents.

### 2. Integrity Verification
SHA-256 hashing and HMAC are used to verify that documents have not been modified without authorization.

### 3. Prompt Injection Protection
The application includes checks to identify and block suspicious prompt injection attempts.

### 4. Data Leakage Prevention
Sensitive information is checked before responses are displayed to users.

### 5. Role-Based Access Control
HR and Employee users have access to documents according to their assigned permissions.

## ⚙️ Installation & Setup

**Step 1: Clone the repository**

```bash
git clone https://github.com/YOUR-USERNAME/Secure-RAG-project.git
```

**Step 2: Open the project directory**

```bash
cd Secure-RAG-project
```

**Step 3: Install dependencies**

```bash
pip install streamlit cryptography requests pypdf
```

Install any additional dependencies required by the project.

**Step 4: Install Ollama**

Download Ollama:

https://ollama.com/

**Step 5: Download the model**

```bash
ollama pull llama3.2:3b
```

**Step 6: Run the application**

```bash
streamlit run app.py
```

## 🧪 Security Testing

The application includes security-related checks for:

- Prompt injection attempts.
- Unauthorized document access.
- Document integrity verification.
- Sensitive data exposure.
- Encrypted document storage.

## 🎓 Project Purpose

This project was developed as an academic Cyber Security project to explore the integration of AI with practical security mechanisms.

It demonstrates how encryption, authentication, integrity verification, and input/output security checks can help make RAG-based applications more secure.

## 👨‍💻 Developer

**Muhammad Hussnain Qamar**

BS Cyber Security Student

**Project:** Secure RAG Application

**Focus Areas:** Cyber Security | AI Security | Secure Document Processing | RAG Security

---

⭐ If you find this project interesting, feel free to explore the repository!
