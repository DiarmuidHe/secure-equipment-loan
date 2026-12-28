# Secure Equipment Loan

Install Python 3.12 or newer. Open PowerShell in the `secure-equipment-loan` folder and run these commands for the first setup.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe .\manage.py init
```

`init` creates one account, `lab-tech`, and prints its setup password once. Don't save the password in this folder. Sign in and replace it straight away, because no other page works until you do. If you lose it before replacing it, rename the instance folder and run `init` again.

The database, keys and audit log are stored in `EquipmentLoanData\instance` in your Windows user folder, outside this project. To use another location, set a full path before running any command.

```powershell
$env:EQUIPMENT_LOAN_INSTANCE = 'D:\PrivateData\equipment-loan'
```

The app refuses a relative path or a folder inside this project. Keep the location out of synced or shared folders.

Start the app with this command each time you want to run it.

```powershell
.\.venv\Scripts\python.exe .\manage.py serve
```

Open [https://127.0.0.1:5447/login](https://127.0.0.1:5447/login) and sign in. If your browser shows a certificate warning, check the certificate fingerprint against the one printed by `init` or `renew-cert` before accepting it.

To create a student account, choose **Create a student account** on the sign-in page. New accounts are always students. Use a fictional username and a password of at least 15 characters.

The HTTPS certificate lasts 30 days. This command replaces it and keeps the data and other keys. Restart the app afterwards.

```powershell
.\.venv\Scripts\python.exe .\manage.py renew-cert
```

Run the tests with this command. They use temporary keys and data, not the live instance.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

To run the optional baseline preview, open a second PowerShell window in the same folder and run this command.

```powershell
.\.venv\Scripts\python.exe .\manage.py serve-baseline
```

Open [http://localhost:5448/](http://localhost:5448/).
