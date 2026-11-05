# CryptoRadar - صورة Docker كاملة
FROM python:3.12-slim

LABEL maintainer="CryptoRadar Project"
LABEL description="منصة اكتشاف وإثبات وترتيب مخاطر RSA والتحقق من أمان الهجرة إلى PQC"

# أدوات البناء المطلوبة لـ liboqs-python (بناء من المصدر)
RUN apt-get update && apt-get install -y \
    cmake \
    build-essential \
    ninja-build \
    libssl-dev \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# ننسخ requirements أولًا لتفعيل Docker layer caching (أسرع إعادة بناء)
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# نحضّر liboqs مسبقًا أثناء بناء الصورة (بدل أول تشغيل، لتفادي تأخير أول استخدام)
RUN python3 -c "import oqs; print('liboqs built successfully:', oqs.get_enabled_kem_mechanisms()[:3])"

# ننسخ باقي المشروع
COPY . .

# نولّد بيانات العينة تلقائيًا عند البناء
RUN python3 make_samples.py && python3 make_jwt_sample.py

EXPOSE 8000

CMD ["python3", "m6_ui/app.py"]
