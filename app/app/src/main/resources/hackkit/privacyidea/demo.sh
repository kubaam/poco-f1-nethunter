cat > "$HK_WORK/pi.cfg" <<CFG
SUPERUSER_REALM = ["admin"]
SQLALCHEMY_DATABASE_URI = "sqlite:///$HK_WORK/pi.sqlite"
SECRET_KEY = "$(openssl rand -hex 24)"
PI_PEPPER = "$(openssl rand -hex 24)"
PI_ENCFILE = "$HK_WORK/enckey"
PI_AUDIT_MODULE = "privacyidea.lib.auditmodules.base"
PI_AUDIT_NO_SIGN = True
CFG
openssl rand 96 > "$HK_WORK/enckey"
cp mfa_demo.py "$HK_WORK/"; cd "$HK_WORK"
export PRIVACYIDEA_CONFIGFILE="$HK_WORK/pi.cfg"
python mfa_demo.py
