FROM alpine:3.12.0@sha256:185518070891758909c9f839cf4ca393ee977ac378609f700f60a771a2dfe321
RUN apk add --no-cache python3
WORKDIR /app
COPY requirements.txt app.py settings.py ./
EXPOSE 8080
CMD ["python3", "app.py"]
