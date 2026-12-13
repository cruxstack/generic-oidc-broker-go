package cognito

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

// Code purposes.
const (
	PurposeSignUp      = "sign_up"
	PurposeVerifyEmail = "verify_email"
	PurposeSignIn      = "sign_in"
)

var codeLifetimes = map[string]time.Duration{
	PurposeSignUp:      24 * time.Hour,
	PurposeVerifyEmail: 24 * time.Hour,
	PurposeSignIn:      3 * time.Minute,
}

var codeSubjects = map[string]string{
	PurposeSignUp:      "Your verification code",
	PurposeVerifyEmail: "Your verification code",
	PurposeSignIn:      "Your sign-in code",
}

// EmailCode is a code sent to a user by email.
type EmailCode struct {
	PoolID   string    `json:"pool_id"`
	Username string    `json:"username"`
	Email    string    `json:"email"`
	Purpose  string    `json:"purpose"`
	Code     string    `json:"code"`
	Sent     time.Time `json:"sent"`
	Expires  time.Time `json:"expires"`
}

// codeDelivery is a Cognito CodeDeliveryDetailsType.
type codeDelivery struct {
	AttributeName  string `json:"AttributeName"`
	DeliveryMedium string `json:"DeliveryMedium"`
	Destination    string `json:"Destination"`
}

func codeKey(poolID, username, purpose string) string {
	return poolID + "|" + strings.ToLower(username) + "|" + purpose
}

// sendCode makes a code for u, mails it to email when a mailer is set, and
// keeps it for the admin routes. e.mu must be held.
func (e *Emulator) sendCode(p *pool, u *User, email, purpose string) codeDelivery {
	n, _ := rand.Int(rand.Reader, big.NewInt(1_000_000))
	now := e.now()
	code := &EmailCode{
		PoolID: p.cfg.ID, Username: u.Username, Email: email, Purpose: purpose,
		Code: fmt.Sprintf("%06d", n), Sent: now, Expires: now.Add(codeLifetimes[purpose]),
	}
	e.emailCodes[codeKey(p.cfg.ID, u.Username, purpose)] = code
	e.logger.Info("email code made", "pool", p.cfg.ID, "username", u.Username, "purpose", purpose)
	if e.mailer != nil && email != "" {
		go func() {
			body := fmt.Sprintf("Your code is %s\r\n\r\nSent by the local Amazon Cognito stand-in.\r\n", code.Code)
			if err := e.mailer.Send(email, codeSubjects[purpose], body); err != nil {
				e.logger.Warn("sending an email code failed", "error", err)
			}
		}()
	}
	return codeDelivery{AttributeName: "email", DeliveryMedium: "EMAIL", Destination: maskEmail(email)}
}

// takeCode checks and consumes a code. e.mu must be held.
func (e *Emulator) takeCode(p *pool, u *User, purpose, code string) error {
	key := codeKey(p.cfg.ID, u.Username, purpose)
	pending, ok := e.emailCodes[key]
	switch {
	case !ok || pending.Code != code:
		return apiErr("CodeMismatchException", "Invalid verification code provided, please try again.")
	case e.now().After(pending.Expires):
		delete(e.emailCodes, key)
		return apiErr("ExpiredCodeException", "Invalid code provided, please request a code again.")
	}
	delete(e.emailCodes, key)
	return nil
}

// Codes returns the unused codes of a pool's user, found by username or
// email address, newest first. With name empty it returns every code.
func (e *Emulator) Codes(poolID, name string) ([]EmailCode, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.pool(poolID)
	if err != nil {
		return nil, err
	}
	var u *User
	if name != "" {
		if u = p.findUser(name); u == nil {
			return nil, apiErr("UserNotFoundException", "User does not exist.")
		}
	}
	var codes []EmailCode
	for _, c := range e.emailCodes {
		if c.PoolID == poolID && (u == nil || p.sameName(c.Username, u.Username)) {
			codes = append(codes, *c)
		}
	}
	slices.SortFunc(codes, func(a, b EmailCode) int { return b.Sent.Compare(a.Sent) })
	return codes, nil
}

// maskEmail hides most of an address, as Cognito's code delivery details
// do.
func maskEmail(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" {
		return "***"
	}
	return local[:1] + "***@" + domain[:1] + "***"
}
