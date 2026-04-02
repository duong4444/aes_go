package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"
)

// ================================================================
//  AES-128 tự implement hoàn toàn - KHÔNG dùng thư viện crypto
//  Môn: Cơ sở Bảo mật An toàn Thông tin
//  Thuật toán: AES-128 (ECB mode, PKCS#7 padding)
// ================================================================

// ---------------- Lookup Tables ---------------------------------

// S-Box chuẩn AES
var sBox = [256]byte{
	//	0	1	2		3	4		5	6		7	8		9	A		B	C		D	E		F
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, // 0
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, // 1
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, // 2
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, // 3
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, // 4
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, // 5
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, // 6
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, // 7
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, // 8
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, // 9
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, // A
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, // B
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, // C
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, // D
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, // E
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16, // F
}

// Inverse S-Box chuẩn AES
var invSBox = [256]byte{
	0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
	0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
	0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
	0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
	0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
	0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
	0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
	0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
	0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
	0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
	0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
	0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
	0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
	0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
	0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
	0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
}

// Round constants (Rcon) - dùng trong Key Expansion (kích thước đầy đủ 256 bytes)
var rcon = [256]byte{
	//																	*
	0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a,
	0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39,
	0x72, 0xe5, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8,
	0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef,
	0xc5, 0x91, 0x39, 0x72, 0xe5, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b,
	0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3,
	0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe5, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20,
	0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35,
	0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe5, 0xcb, 0x8d, 0x01, 0x02, 0x04,
	0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63,
	0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe5, 0xcb, 0x8d,
	0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f,
	0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72,
	0xe5, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab,
	0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5,
	0x91, 0x39, 0x72, 0xe5, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
}

// ---------------- Key Expansion (Key Schedule) ------------------
// 1 WORD = 4 BYTES
// keyExpansion: mở rộng key thành mảng round key động
//
//	AES-128: key=16 bytes, Nk=4, Nr=10 → 176 bytes (11 round keys)
//	AES-192: key=24 bytes, Nk=6, Nr=12 → 208 bytes (13 round keys)
//	AES-256: key=32 bytes, Nk=8, Nr=14 → 240 bytes (15 round keys)
func keyExpansion(key []byte) []byte {
	// aes128 (chu kỳ 4 word): giữa 2 lần rotword có 3 word XOR thằng,
	// aes192 (chu kỳ 6 word): có 5 XOR thẳng,
	// aes256 (chu kỳ 8 Word): có 7 XOR thẳng hàng
	// trong AES256 chu kỳ sinh khoá gồm 8 Word liên tiếp
	// -> ở giữa chu kỳ 8 Word nếu ko làm gì các word 1-7 bị liên kết theo chuỗ XOR tuyến tính quá dài
	// nên chèn 1 SubWord cẳt đứt sự tuyến tính đó ngay tại điểm giữa
	Nk := len(key) / 4          // số lượng word 32-bit trong key
	Nr := Nk + 6                // số vòng lặp
	totalBytes := (Nr + 1) * 16 // 240
	fmt.Println("totalByte: ", totalBytes)
	// tạo slice, độ dài = totalByte, init full 0
	w := make([]byte, totalBytes)
	copy(w[:len(key)], key)
	// Word đang xét_là_bội_của_4 = SubWord(Rotate(Word_liền_trước)) xor RCON xor (Word_dang_xet - nK)
	// Word đang xét_còn_lại = Word_lien_truoc xor (Word_dang_xet- nK)
	// i= 32(w8),36(w9)
	for i := len(key); i < totalBytes; i += 4 {
		// lấy 4 byte ngay trước vị trí hiện tại (Word liền trước)
		// LẤY WORD LIỀN TRƯỚC
		t0 := w[i-4]
		t1 := w[i-3]
		t2 := w[i-2]
		t3 := w[i-1]
		// TÍNH INDEX XEM PHẢI CHU KỲ MỚI KHÔNG
		wordIdx := i / 4 // check word đầu tiên của chu trình mới // 8 -> 9
		// CHU KỲ MỚI THÌ Word đang xét_là_bội_của_4 = SubWord(Rotate(Word_liền_trước)) xor RCON xor (Word_dang_xet - nK)
		if wordIdx%Nk == 0 { // 8%8=0 , 8,16,24,32,...
			// RotWord , rotate word
			t0, t1, t2, t3 = t1, t2, t3, t0
			// SubWord
			t0 = sBox[t0]
			t1 = sBox[t1]
			t2 = sBox[t2]
			t3 = sBox[t3]
			// XOR với Rcon (Round constant để tạo độ khác biệt giữa mỗi chu kỳ)
			t0 ^= rcon[wordIdx/Nk] // 1
		} else if Nk > 6 && wordIdx%Nk == 4 { //CASE ĐẶC BIỆT CỦA AES-256
			// AES-256: thêm bước SubWord phụ khi word index % 8 == 4
			t0 = sBox[t0]
			t1 = sBox[t1]
			t2 = sBox[t2]
			t3 = sBox[t3]
		}
		// XOR VỚI (WORD - NK)
		prev := i - len(key) // 0, 4
		w[i] = w[prev] ^ t0
		w[i+1] = w[prev+1] ^ t1
		w[i+2] = w[prev+2] ^ t2
		w[i+3] = w[prev+3] ^ t3
	}
	return w
}

// ---------------- Galois Field GF(2^8) --------------------------

// gmul: nhân hai phần tử trong GF(2^8) theo module đa thức x^8+x^4+x^3+x+1
// Sử dụng thuật toán "multiplication by bits" (phép nhân thủ công)
func gmul(a, b byte) byte {
	/**
	phân tích 'b' ra binary, rồi tích luỹ kết quả từng bit.
	loop xét từng bit của b từ thấp đến cao
	If curr_bit_b == 1 => XOR a_curr vào p
	Sau mỗi vòng 'a' được nhân đôi (shift trái 1 bit).
	Nếu 'a' bị tràn khỏi 8bit => XOR với 0x1B để rút gọn về GF(2^8) theo chuẩn AES
	Ví dụ:
	gmul(0x02, 0x05)
	0x02 * (2^0 + 2^2) nhưng trong GF(2^8) thì cộng = xor
	 — b=0x05=00000101, bit 0 và bit 2 của b bằng 1.
	 Vòng 0: bit_0_b=1 -> XOR a=0x02 vào p → p=0x02. a nhân đôi = 0x04
	 Vòng 1: bit_1_b=0 -> a nhân đôi = 0x08
	 Vòng 2: bit_2_b=1 -> a đã nhân đôi 2 lần thành 0x08,
	 					XOR vào p → p=0x02^0x08=0x0A=10. Đúng với phép nhân thông thường 2×5=10."
	vòng 3-7: bit_3->7_b=0 -> không thay đổi p
	*/
	var p byte = 0 // tích tích luỹ
	/*
		s₀' = 02·s₀ ⊕ 03·s₁ ⊕ s₂ ⊕ s₃
		s₁' = s₀ ⊕ 02·s₁ ⊕ 03·s₂ ⊕ s₃
		s₂' = s₀ ⊕ s₁ ⊕ 02·s₂ ⊕ 03·s₃
		s₃' = 03·s₀ ⊕ s₁ ⊕ s₂ ⊕ 02·s₃
	*/
	for i := 0; i < 8; i++ {
		// check từng bit của b từ thấp đến cao
		// Nếu LSB của b = 1 thì XOR a vào p
		if b&1 != 0 {
			p ^= a // (p xor 02) xor 2a222 xor 2a2222 -> 2a222222
		} // 0011.0001
		// a·2 = a << 1 nhưng nếu bit7 =1 thì kết quả bị tràn ra ngoài 8bit.
		// => XOR 0x1B để giữ kết quả trong GF(2^8)
		// check bit7 của A=1 xem dịch trái gây tràn không
		highBit := a & 0x80 // 1000 0000
		a <<= 1             // nhân đôi a (dịch trái 1 bit)
		if highBit != 0 {
			// =1 => bị tràn, cần rút gọn
			a ^= 0x1b // x^8 + x^4 + x^3 + x + 1 (đa thức bất khả quy) , con số tiêu chuẩn như kiểu 12h đồng hồ
		}
		b >>= 1
	}
	return p
}

// ---------------- AES Core Transformations ----------------------

// addRoundKey: XOR state với round key
func addRoundKey(state *[16]byte, roundKey []byte) {
	for i := 0; i < 16; i++ {
		state[i] ^= roundKey[i]
	}
}

// subBytes: thay thế từng byte theo S-Box
func subBytes(state *[16]byte) {
	for i := 0; i < 16; i++ {
		state[i] = sBox[state[i]]
	}
}

// invSubBytes: thay thế từng byte theo Inverse S-Box
func invSubBytes(state *[16]byte) {
	for i := 0; i < 16; i++ {
		state[i] = invSBox[state[i]]
	}
}

// shiftRows: dịch vòng trái từng hàng
//
//	row 0: không dịch
//	row 1: dịch trái 1
//	row 2: dịch trái 2
//	row 3: dịch trái 3
func shiftRows(state *[16]byte) {
	// row 1 (index 1, 5, 9, 13): dịch trái 1
	state[1], state[5], state[9], state[13] =
		state[5], state[9], state[13], state[1]

	// row 2 (index 2, 6, 10, 14): dịch trái 2
	state[2], state[6], state[10], state[14] =
		state[10], state[14], state[2], state[6]

	// row 3 (index 3, 7, 11, 15): dịch trái 3
	state[3], state[7], state[11], state[15] =
		state[15], state[3], state[7], state[11]
}

// invShiftRows: dịch vòng phải từng hàng (ngược ShiftRows)
func invShiftRows(state *[16]byte) {
	// row 1: dịch phải 1
	state[1], state[5], state[9], state[13] =
		state[13], state[1], state[5], state[9]

	// row 2: dịch phải 2 (= dịch trái 2)
	state[2], state[6], state[10], state[14] =
		state[10], state[14], state[2], state[6]

	// row 3: dịch phải 3
	state[3], state[7], state[11], state[15] =
		state[7], state[11], state[15], state[3]
}

// mixColumns: trộn từng cột theo ma trận GF(2^8)
//
//	Ma trận MixColumns:
//	| 2 3 1 1 |
//	| 1 2 3 1 |
//	| 1 1 2 3 |
//	| 3 1 1 2 |
func mixColumns(state *[16]byte) {
	for c := 0; c < 4; c++ {
		// 0.1.2.3__4.5.6.7__8.9.10.11__12.13.14.15
		s0 := state[c*4+0]
		s1 := state[c*4+1]
		s2 := state[c*4+2]
		s3 := state[c*4+3]
		/*
			s₀' = 02·s₀ ⊕ 03·s₁ ⊕ s₂ ⊕ s₃
			s₁' = s₀ ⊕ 02·s₁ ⊕ 03·s₂ ⊕ s₃
			s₂' = s₀ ⊕ s₁ ⊕ 02·s₂ ⊕ 03·s₃
			s₃' = 03·s₀ ⊕ s₁ ⊕ s₂ ⊕ 02·s₃
		*/
		state[c*4+0] = gmul(0x02, s0) ^ gmul(0x03, s1) ^ s2 ^ s3
		state[c*4+1] = s0 ^ gmul(0x02, s1) ^ gmul(0x03, s2) ^ s3
		state[c*4+2] = s0 ^ s1 ^ gmul(0x02, s2) ^ gmul(0x03, s3)
		state[c*4+3] = gmul(0x03, s0) ^ s1 ^ s2 ^ gmul(0x02, s3)
	}
}

// invMixColumns: nghịch đảo MixColumns
//
//	Ma trận InvMixColumns:
//	| 0e 0b 0d 09 |
//	| 09 0e 0b 0d |
//	| 0d 09 0e 0b |
//	| 0b 0d 09 0e |
func invMixColumns(state *[16]byte) {
	for c := 0; c < 4; c++ {
		s0 := state[c*4+0]
		s1 := state[c*4+1]
		s2 := state[c*4+2]
		s3 := state[c*4+3]

		state[c*4+0] = gmul(0x0e, s0) ^ gmul(0x0b, s1) ^ gmul(0x0d, s2) ^ gmul(0x09, s3)
		state[c*4+1] = gmul(0x09, s0) ^ gmul(0x0e, s1) ^ gmul(0x0b, s2) ^ gmul(0x0d, s3)
		state[c*4+2] = gmul(0x0d, s0) ^ gmul(0x09, s1) ^ gmul(0x0e, s2) ^ gmul(0x0b, s3)
		state[c*4+3] = gmul(0x0b, s0) ^ gmul(0x0d, s1) ^ gmul(0x09, s2) ^ gmul(0x0e, s3)
	}
}

// ---------------- AES Block Encrypt / Decrypt -------------------

// aesEncryptBlock: mã hóa 1 block 16 bytes, hỗ trợ AES-128/192/256
// ek là expanded key, Nr = số vòng (10/12/14)
func aesEncryptBlock(block [16]byte, ek []byte, Nr int) [16]byte {
	var state [16]byte = block

	// Round 0: AddRoundKey
	addRoundKey(&state, ek[0:16])

	// Round 1 đến Nr-1
	for round := 1; round < Nr; round++ {
		subBytes(&state)
		shiftRows(&state)
		mixColumns(&state)
		addRoundKey(&state, ek[round*16:(round+1)*16])
	}

	// Round cuối (không có MixColumns)
	subBytes(&state)
	shiftRows(&state)
	addRoundKey(&state, ek[Nr*16:(Nr+1)*16])

	return state
}

// aesDecryptBlock: giải mã 1 block 16 bytes, hỗ trợ AES-128/192/256
func aesDecryptBlock(block [16]byte, ek []byte, Nr int) [16]byte {
	var state [16]byte = block

	// AddRoundKey với round key cuối
	addRoundKey(&state, ek[Nr*16:(Nr+1)*16])

	// Giải mã từ round Nr-1 về 1
	for round := Nr - 1; round >= 1; round-- {
		invShiftRows(&state)
		invSubBytes(&state)
		addRoundKey(&state, ek[round*16:(round+1)*16])
		invMixColumns(&state)
	}

	// Round 0 (final)
	invShiftRows(&state)
	invSubBytes(&state)
	addRoundKey(&state, ek[0:16])

	return state
}

// ---------------- Padding (PKCS#7) ------------------------------

// pkcs7Pad: thêm padding cho plaintext về bội số của 16 bytes
func pkcs7Pad(data []byte) []byte {
	padLen := 16 - len(data)%16
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)
	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	return padded
}

// pkcs7Unpad: xóa padding sau khi giải mã (kiểm tra chặt chẽ để phát hiện sai key)
func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("Dữ liệu trống")
	}
	padLen := int(data[len(data)-1])
	fmt.Println("padLen: ", padLen)
	if padLen == 0 || padLen > 16 || padLen > len(data) {
		return nil, fmt.Errorf("Padding không hợp lệ(có thể sai key cục bộ)")
	}
	// Kiểm tra xem tất cả các byte padding có mang giá trị giống nhau không
	// data[start:] <=> cắt từ vị trí start đến hết mảng
	for _, b := range data[len(data)-padLen:] {
		if int(b) != padLen {
			return nil, fmt.Errorf("Padding format error (sai key AES)")
		}
	}
	// data[:end] cắt từ đầu đến 'end' (ko kèm end)
	return data[:len(data)-padLen], nil
}

// ---------------- Encrypt / Decrypt (ECB mode) ------------------

// aesEncrypt: mã hóa toàn bộ plaintext (ECB mode, hỗ trợ 128/192/256)
func aesEncrypt(plaintext []byte, key []byte) []byte {
	ek := keyExpansion(key)
	fmt.Println("expansion key: ", ek)
	Nr := len(key)/4 + 6
	fmt.Println("plaintext: ", plaintext)
	padded := pkcs7Pad(plaintext)
	fmt.Println("padded: ", padded)
	// tạo mảng lưu ciphertext (chèn thêm padding)
	ciphertext := make([]byte, len(padded))
	for i := 0; i < len(padded); i += 16 {
		var block [16]byte
		// copy 16 byte từ padded[] vào block[] , ex: [0,16] <=> 0 -> 15, [16,32]
		copy(block[:], padded[i:i+16])
		// trả về 16 byte mã hoá
		enc := aesEncryptBlock(block, ek, Nr)
		// copy enc[] vào ciphertext[0...] -> ciphertext[16...]
		copy(ciphertext[i:], enc[:])
	}
	return ciphertext
}

// aesDecrypt: giải mã toàn bộ ciphertext (ECB mode, hỗ trợ 128/192/256)
func aesDecrypt(ciphertext []byte, key []byte) ([]byte, error) {
	ek := keyExpansion(key)
	Nr := len(key)/4 + 6
	plaintext := make([]byte, len(ciphertext))
	for i := 0; i < len(ciphertext); i += 16 {
		var block [16]byte
		copy(block[:], ciphertext[i:i+16])
		dec := aesDecryptBlock(block, ek, Nr)
		copy(plaintext[i:], dec[:])
	}
	fmt.Println("plaintext_decrypted: ", plaintext)
	return pkcs7Unpad(plaintext)
}

// ---------------- Utility ---------------------------------------

// bytesToHex: chuyển []byte sang chuỗi hex
func bytesToHex(data []byte) string {
	return hex.EncodeToString(data)
}

// hexToBytes: chuyển chuỗi hex sang []byte
func hexToBytes(h string) ([]byte, error) {
	return hex.DecodeString(h)
}

// formatDuration: định dạng thời gian hiển thị rõ ràng
func formatDuration(d time.Duration) string {
	ns := d.Nanoseconds()
	if ns < 1000 {
		return fmt.Sprintf("%d ns", ns)
	} else if ns < 1_000_000 {
		return fmt.Sprintf("%.3f µs", float64(ns)/1000.0)
	} else if ns < 1_000_000_000 {
		// vd 3 456 000ns = 3.456 ms
		return fmt.Sprintf("%.3f ms", float64(ns)/1_000_000.0)
	}
	return fmt.Sprintf("%.3f s", float64(ns)/1_000_000_000.0)
}

func main() {
	// os.Stdin: luồng dữ liệu hệ thống nhận tín hiệu từ bàn phím
	// bufio.NewReader: tạo 1 bộ đệm để bọc bàn phím lại,
	// thay vì đọc từng chữ cái, reader đọc toàn bộ 1 câu dài cho đến khi Enter
	reader := bufio.NewReader(os.Stdin)

	for {
		fmt.Println("╔═══════════════════════════════════════════════════════╗")
		fmt.Println("║      CHƯƠNG TRÌNH MÃ HÓA / GIẢI MÃ AES-128/192/256    ║")
		fmt.Println("║   		   Không dùng thư viện crypto 			 	 ║")
		fmt.Println("╚═══════════════════════════════════════════════════════╝")
		fmt.Println()
		fmt.Println("Chọn tính năng:")
		fmt.Println("  1. Mã hoá (Encrypt)")
		fmt.Println("  2. Giải mã (Decrypt)")
		fmt.Println("  0. Thoát")
		fmt.Print("\nNhập lựa chọn của bạn (0/1/2): ")
		// đọc tất cả input kèm "\n" ex: "123\n" || "123\r\n"
		line, _ := reader.ReadString('\n')
		// fmt.Print(line)
		choice := strings.TrimSpace(line)

		if choice == "0" {
			fmt.Println("Tạm biệt!")
			break
		} else if choice == "1" {
			runEncryptFlow(reader)
		} else if choice == "2" {
			runDecryptFlow(reader)
		} else {
			fmt.Println("[!] Lựa chọn không hợp lệ, vui lòng chọn lại.")
			fmt.Println()
		}
	}
}

// ── LUỒNG MÃ HÓA ──────────────────────────────────────────────
func runEncryptFlow(reader *bufio.Reader) {
	fmt.Println("\n--- [MÃ HOÁ AES] ---")
	// Nhập plaintext
	var plaintext string
	for {
		fmt.Print("Nhập dữ liệu cần mã hoá (tối thiểu 15 ký tự): ")
		line, _ := reader.ReadString('\n')
		plaintext = strings.TrimRight(line, "\r\n")
		// fmt.Print(plaintext)
		if len(plaintext) >= 15 {
			break
		}
		fmt.Printf("  [!] Cần ít nhất 15 ký tự (hiện tại: %d ký tự). Vui lòng thử lại.\n", len(plaintext))
	}

	keyBits, key := inputKey(reader)
	fmt.Println("______________________")
	fmt.Println(keyBits)
	fmt.Println(key)

	fmt.Println()
	fmt.Println("-------------------------------------------------------")
	fmt.Printf("Plaintext      : %s\n", plaintext)
	fmt.Printf("Độ dài         : %d ký tự\n", len(plaintext))
	fmt.Printf("AES mode       : AES-%d\n", keyBits)
	fmt.Printf("Key (ASCII)    : %s\n", string(key))
	fmt.Println("-------------------------------------------------------")

	startEncrypt := time.Now()
	// chuyển bản mã thành byte, truyền bản mã và key (đều dạng byte)
	ciphertext := aesEncrypt([]byte(plaintext), key)
	encryptDuration := time.Since(startEncrypt)

	fmt.Println("[KẾT QUẢ MÃ HOÁ]")
	fmt.Printf("  Ciphertext (hex) : %s\n", bytesToHex(ciphertext))
	fmt.Printf("  Độ dài cipher    : %d bytes\n", len(ciphertext))
	fmt.Printf("  Thời gian mã hoá : %s\n", formatDuration(encryptDuration))
	fmt.Println("-------------------------------------------------------")
	fmt.Println()
}

// ── LUỒNG GIẢI MÃ ─────────────────────────────────────────────
func runDecryptFlow(reader *bufio.Reader) {
	fmt.Println("\n--- [GIẢI MÃ AES] ---")
	var ciphertext []byte
	// Nhập ciphertext (hex length % 32 == 0)
	for {
		fmt.Print("Nhập bản mã cần giải (dạng chuỗi Hex): ")
		line, _ := reader.ReadString('\n')
		hexStr := strings.TrimRight(line, "\r\n")

		var err error
		ciphertext, err = hexToBytes(hexStr)
		if err != nil {
			fmt.Println("  [!] Chuỗi Hex không hợp lệ. Vui lòng kiểm tra lại.")
			continue
		}
		if len(ciphertext) == 0 || len(ciphertext)%16 != 0 {
			fmt.Println("  [!] Độ dài bản mã sai (Không phải bội số của 16 bytes). Vui lòng nhập lại bản mã AES tiêu chuẩn.")
			continue
		}
		break
	}

	keyBits, key := inputKey(reader)

	fmt.Println()
	fmt.Println("-------------------------------------------------------")
	fmt.Printf("Ciphertext (hex): %s\n", bytesToHex(ciphertext))
	fmt.Printf("Độ dài          : %d bytes\n", len(ciphertext))
	fmt.Printf("AES mode        : AES-%d\n", keyBits)
	fmt.Println("-------------------------------------------------------")

	startDecrypt := time.Now()
	decrypted, err := aesDecrypt(ciphertext, key)
	decryptDuration := time.Since(startDecrypt)

	fmt.Println("[KẾT QUẢ GIẢI MÃ]")
	if err != nil {
		fmt.Println("  [ERROR] Giải mã thất bại!")
		fmt.Println("  (Nguyên nhân do SAI KEY, hoặc sai AES mode, hoặc Ciphertext bị lỗi)")
	} else {
		fmt.Printf("  Decrypted text   : %s\n", string(decrypted))
	}
	fmt.Printf("  Thời gian giải mã: %s\n", formatDuration(decryptDuration))
	fmt.Println("-------------------------------------------------------")
	fmt.Println()
}

// inputKey: Hàm hỗ trợ nhập và xác thực chiều dài Key (128/192/256)
func inputKey(reader *bufio.Reader) (int, []byte) {
	var keyBits int
	for {
		fmt.Print("Chọn độ dài khoá AES (128 / 192 / 256 bit): ")
		var input string
		line, _ := reader.ReadString('\n')
		input = strings.TrimSpace(line)
		switch input {
		case "128", "192", "256":
			fmt.Sscan(input, &keyBits)
		default:
			fmt.Println("  [!] Vui lòng chỉ nhập 128, 192 hoac 256.")
			continue
		}
		break
	}
	keyLen := keyBits / 8

	var key []byte
	for {
		fmt.Printf("Nhập khoá AES-%d (chính xác %d ký tự / %d bytes): ", keyBits, keyLen, keyLen)
		line, _ := reader.ReadString('\n')
		keyStr := strings.TrimRight(line, "\r\n")
		fmt.Println(keyStr)
		if len(keyStr) == keyLen {
			key = []byte(keyStr)
			break
		}
		fmt.Printf("  [!] Key phải có chính xác %d ký tự (bạn nhập %d ký tự). Thử lại.\n", keyLen, len(keyStr))
	}
	return keyBits, key
}
