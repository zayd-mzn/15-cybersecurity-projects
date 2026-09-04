package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
	"bytes"
	"encoding/json"
	"os"

	_ "modernc.org/sqlite"
)

// a canary token: a unique URL that logs and alerts whenever it is accessed
type Token struct {
	ID        string
	Memo      string
	CreatedAt time.Time
	Hits      int
}

var db *sql.DB

func main() {
	if err := initDB(); err != nil {
		log.Fatal("could not init database: ", err)
	}
	defer db.Close()

	http.HandleFunc("/", handleRequest)          // catch-all logger
	http.HandleFunc("/t/", handleToken)          // token trigger endpoint
	http.HandleFunc("/generate", handleGenerate) // mint a new token
	log.Println("Canary server listening on http://localhost:8000")
	err := http.ListenAndServe(":8000", nil)
	if err != nil {
		log.Fatal(err)
	}
}

func initDB() error {
	var err error
	db, err = sql.Open("sqlite", "canary.db")
	if err != nil {
		return err
	}

	// verify the connection actually works 
	if err = db.Ping(); err != nil {
		return err
	}

	// create the table if it doesn't already exist 
	schema := `
	CREATE TABLE IF NOT EXISTS tokens (
		id	TEXT PRIMARY KEY,
		memo	TEXT,
		created_at	TEXT,
		hits	INTEGER 
	);`
	_, err = db.Exec(schema)
	return err
}

func handleRequest(w http.ResponseWriter, r *http.Request) {
	log.Printf("Hit received from %s - path: %s", r.RemoteAddr, r.URL.Path)
	fmt.Fprintln(w, "OK")
}

func handleToken(w http.ResponseWriter, r *http.Request) {
	// URL is something like /t/abc
	tokenID := strings.TrimPrefix(r.URL.Path, "/t/") // to leave just the ID

	if tokenID == "" {
		http.NotFound(w, r)
		return
	}

	// look up the token 
	var memo string
	var hits int
	err := db.QueryRow(
		"SELECT memo, hits FROM tokens WHERE id = ?",
		tokenID,	
	).Scan(&memo, &hits)

	if err == sql.ErrNoRows {
		// unknown token 
		http.NotFound(w, r)
		return 
	}
	if err != nil {
		log.Printf("DB query error: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return 
	}

	// if the token is known 
	hits++
	_, err = db.Exec("UPDATE tokens SET hits = ? WHERE id = ?", hits, tokenID)
	if err != nil {
		log.Printf("DB update error: %v", err)
	}

	log.Printf("TOKEN TRIGGERED - id=%s memo=%q hits=%d from %s ua=%q",
		tokenID, memo, hits, r.RemoteAddr, r.UserAgent())
	msg := fmt.Sprintf("Canary triggered!\nMemo: %s\nToken: %s\nHits: %d\nFrom: %s\nUser-Agent: %s",
		memo, tokenID, hits, r.RemoteAddr, r.UserAgent())
	go sendAlert(msg)
	fmt.Fprintln(w, "OK")
}

func handleGenerate(w http.ResponseWriter, r *http.Request) {
	id, err := generateTokenID()
	if err != nil {
		http.Error(w, "could not generate token", http.StatusInternalServerError)
		return
	}

	// read the optional memo query param
	memo := r.URL.Query().Get("memo")
	createdAt := time.Now().Format(time.RFC3339)
	
	_, err = db.Exec(
		"INSERT INTO tokens (id, memo, created_at, hits) VALUES (?,?,?,?)",
		id, memo, createdAt, 0, 
	)
	
	if err != nil {
		http.Error(w, "could not save token", http.StatusInternalServerError)
		log.Printf("DB insert error: %v", err)
		return 
	}

	tokenURL := fmt.Sprintf("http://localhost:8000/t/%s", id)
	log.Printf("NEW TOKEN generated - id=%s memo=%q", id, memo)
	fmt.Fprintf(w, "New canary token: %s\n", tokenURL)
}

func generateTokenID() (string, error) {
	// creating a slice
	b := make([]byte, 8)

	// fill it with secure random bytes
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}

	// encode those bytes as a hex string 8 bytes -> 16 hex chars
	return hex.EncodeToString(b), nil
}

func sendAlert(message string) {
	webhookURL := os.Getenv("CANARY_WEBHOOK")
	if webhookURL == "" {
		// no webhook configured 
		return 
	}

	// Discord expects JSON like {"content" : "..."}
	payload := map[string]string{"content": message}
	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("alert : failed to build payload: %v", err)
		return 
	}

	resp, err := http.Post(webhookURL, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Printf("alert: failed to send: %v", err)
		return 
	}
	defer resp.Body.Close()
	
	if resp.StatusCode >= 300 {
		log.Printf("alert: webhook returned status %d", resp.StatusCode)
	}
} 
