package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // Required for the default TOTP profile used by authenticators.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func randomBytes(size int) []byte {
	b := make([]byte, size)
	rand.Read(b)
	return b
}

func token() string {
	return base64.RawURLEncoding.EncodeToString(randomBytes(32))
}

func digest(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

func validToken(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32
}

const passwordPrefix = "$argon2id$v=19$m=65536,t=3,p=2$"

func derivePassword(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
}

func passwordHash(password string) string {
	salt := randomBytes(16)
	return passwordPrefix + base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(derivePassword(password, salt))
}

func passwordMatches(password, stored string) bool {
	parts, valid := strings.CutPrefix(stored, passwordPrefix)
	if !valid {
		return false
	}
	saltValue, hashValue, valid := strings.Cut(parts, "$")
	salt, saltErr := base64.RawStdEncoding.DecodeString(saltValue)
	expected, hashErr := base64.RawStdEncoding.DecodeString(hashValue)
	if !valid || saltErr != nil || hashErr != nil || len(salt) != 16 || len(expected) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(derivePassword(password, salt), expected) == 1
}

func totpCode(seed []byte, counter int64) string {
	var value [8]byte
	binary.BigEndian.PutUint64(value[:], uint64(counter))
	mac := hmac.New(sha1.New, seed)
	mac.Write(value[:])
	result := mac.Sum(nil)
	offset := result[len(result)-1] & 15
	number := binary.BigEndian.Uint32(result[offset:offset+4]) & 0x7fff_ffff
	return fmt.Sprintf("%06d", number%1_000_000)
}

func verifyTOTP(seed []byte, code string, now time.Time, last int64) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	current := now.Unix() / 30
	for counter := current - 1; counter <= current+1; counter++ {
		if counter > last && subtle.ConstantTimeCompare([]byte(totpCode(seed, counter)), []byte(code)) == 1 {
			return counter, true
		}
	}
	return 0, false
}
