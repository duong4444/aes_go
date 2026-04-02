# ── Stage 1: Build ───────────────────────────────────────────────
FROM golang:1.22-alpine AS builder

# Tạo thư mục /app trong container, mọi lệnh sau chạy trong đây
WORKDIR /app

# Copy source vào container
COPY main.go .

# Build static binary (no CGO dependencies)
# CGO_ENABLED=0 -> build binary tĩnh (ko phụ thuộc thư viện hệ thống)
# GOOS chỉ định OS target khi build
# go build -> compile code Go -> binary
# -o aes-server -> output file tên aes-server
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o aes-server main.go

# ── Stage 2: Run ─────────────────────────────────────────────────
FROM alpine:3.19

# Security: run as non-root - tạo user+group nội bộ tên 'app' để chạy container an toàn hơn, ko dùng root
RUN addgroup -S app && adduser -S app -G app

WORKDIR /app

# Copy binary from builder (stage 1), ko copy Go, ko copy source
COPY --from=builder /app/aes-server .

# Copy static assets (HTML, CSS, JS, ...)
COPY static/ ./static/

# Ownership - cho user 'app' quyền sở hữu file
RUN chown -R app:app /app
# Chạy container bằng user thường (ko phải root)
USER app

EXPOSE 8080
# Lệnh chạy khi container start
CMD ["./aes-server"]
