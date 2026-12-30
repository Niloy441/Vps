# NiloyCloud Panel + Windows-look RDP desktop (XFCE themed as Windows 10)
# in ONE image. The Desktop tab is a real browser desktop, proxied through
# the panel's own port (works on single-port free hosts).
FROM python:3.12-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    xfce4-session xfce4-panel xfwm4 xfdesktop4 xfce4-terminal thunar \
    xfce4-whiskermenu-plugin mousepad ristretto \
    tigervnc-standalone-server dbus-x11 x11-xserver-utils \
    fonts-dejavu-core curl git nano procps ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# Windows 10 GTK/XFWM theme + icon theme (B00merang, GPL) for the RDP desktop
RUN git clone -q --depth 1 https://github.com/B00merang-Project/Windows-10.git /tmp/win-theme \
    && git clone -q --depth 1 https://github.com/B00merang-Artwork/Windows-10.git /tmp/win-icons \
    && mkdir -p /usr/share/themes/Windows-10 /usr/share/icons/Windows-10 \
    && cp -r /tmp/win-theme/gtk-2.0 /tmp/win-theme/gtk-3.0 /tmp/win-theme/gtk-3.20 \
             /tmp/win-theme/gtk-4.0 /tmp/win-theme/xfwm4 /tmp/win-theme/xfce-notify-4.0 \
             /tmp/win-theme/index.theme /usr/share/themes/Windows-10/ \
    && cp -r /tmp/win-icons/16x16 /tmp/win-icons/22x22 /tmp/win-icons/24x24 \
             /tmp/win-icons/32x32 /tmp/win-icons/48x48 /tmp/win-icons/128x128 \
             /tmp/win-icons/index.theme /usr/share/icons/Windows-10/ \
    && rm -rf /tmp/win-theme /tmp/win-icons
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PORT=5000 DATA_DIR=/app/data
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s CMD python3 -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','5000')+'/health')"
CMD ["sh","-c","gunicorn app:app --bind 0.0.0.0:${PORT:-5000} --workers 1 --worker-class gthread --threads 16 --timeout 300"]
