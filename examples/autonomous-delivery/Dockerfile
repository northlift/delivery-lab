FROM python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /app
COPY --chmod=0555 app/server.py /app/server.py
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python3", "-u", "/app/server.py"]
