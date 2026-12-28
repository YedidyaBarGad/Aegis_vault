//go:build web

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/YedidyaBarGad/Aegis_vault/auth"
	"github.com/YedidyaBarGad/Aegis_vault/models"
	"github.com/YedidyaBarGad/Aegis_vault/storage"
	"github.com/YedidyaBarGad/Aegis_vault/util"
	"github.com/gorilla/mux"
	"github.com/joho/godotenv"
	"github.com/skratchdot/open-golang/open"
	"golang.org/x/crypto/bcrypt"
)

// Aegis Vault
const usersDir = "users_data"
const allUsersPath = "users_data/users.json"
const sessionCookieName = "session_token"
const sessionLifetime = 24 * time.Hour
const maxUsernameLength = 64
const maxRequestBytes = 64 << 10
const maxAttemptsPerMinute = 10

var (
	templates *template.Template

	// storeMu covers every load-change-save of a vault or the users file, so that no change is lost.
	storeMu sync.Mutex

	// sessions maps the random cookie value to the session. The master password never leaves the server.
	sessionsMu sync.Mutex
	sessions   = map[string]*Session{}
)

type sessionContextKey struct{}

// PageData is the data structure used to pass data to templates
type PageData struct {
	Error       string
	Message     string
	Credentials []models.Credential
	Credential  *models.Credential
}

// Session represents a user's active session.
type Session struct {
	Username  string
	VaultPW   []byte
	VaultPath string
	Expires   time.Time
}

func init() {
	// Load HTML templates
	templates = template.Must(template.ParseFiles(
		filepath.Join("templates", "entry.html"),
		filepath.Join("templates", "login.html"),
		filepath.Join("templates", "login.html"),
		filepath.Join("templates", "register.html"),
		filepath.Join("templates", "dashboard.html"),
		filepath.Join("templates", "add.html"),
		filepath.Join("templates", "update.html"),
		filepath.Join("templates", "confirm_delete.html"),
	))
	log.Println("Templates loaded.")

	// Ensure users data directory exists
	if err := os.MkdirAll(usersDir, 0700); err != nil {
		log.Fatalf("Failed to create users data directory: %v", err)
	}
	// Directories made by older versions were readable by everyone
	if err := os.Chmod(usersDir, 0700); err != nil {
		log.Printf("Warning: could not make %s private: %v", usersDir, err)
	}

	// Ensure .env file exists and load environment variables
	util.EnsureEnvFileExists()
	godotenv.Load()

	// Never continue with an empty list after an error: the next registration would overwrite the real one
	users, err := models.LoadUsers(allUsersPath)
	if err != nil {
		log.Fatalf("Failed to load %s: %v. If .env was lost or replaced, restore the original file.", allUsersPath, err)
	}
	log.Printf("Loaded %d users from %s.", users.Number, allUsersPath)
}

// setSessionCookie sends the session cookie. A negative maxAge deletes it.
func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   r.Header.Get("X-Forwarded-Proto") == "https", // set by an HTTPS proxy in front of this server
		SameSite: http.SameSiteLaxMode,
	})
}

// startSession stores the session on the server and sends its random token to the browser.
func startSession(w http.ResponseWriter, r *http.Request, session *Session) {
	now := time.Now()
	session.Expires = now.Add(sessionLifetime)
	token := rand.Text()

	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	for t, s := range sessions {
		if now.After(s.Expires) {
			delete(sessions, t)
		}
	}
	sessions[token] = session
	setSessionCookie(w, r, token, int(sessionLifetime.Seconds()))
}

// findSession returns the session of the request cookie, or nil if there is none or it has expired.
func findSession(r *http.Request) *Session {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil
	}
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	session := sessions[cookie.Value]
	if session == nil || time.Now().After(session.Expires) {
		return nil
	}
	return session
}

// renderTemplate renders the specified template with the provided data.
func renderTemplate(w http.ResponseWriter, tmplName string, data interface{}) {
	err := templates.ExecuteTemplate(w, tmplName+".html", data)
	if err != nil {
		http.Error(w, "Template render error: "+err.Error(), http.StatusInternalServerError)
	}
}

// isAuthenticated is a middleware that checks for a valid session.
func isAuthenticated(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := findSession(r)
		if session == nil {
			http.Redirect(w, r, "/login?error="+url.QueryEscape("Please log in to access this page."), http.StatusSeeOther)
			return
		}

		if r.Method == http.MethodPost {
			// Read the form before taking the lock, so a slow client cannot hold it
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Invalid form.", http.StatusBadRequest)
				return
			}
			storeMu.Lock()
			defer storeMu.Unlock()
		}

		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, session)))
	})
}

// getSessionFromRequest returns the session set by the isAuthenticated middleware.
func getSessionFromRequest(r *http.Request) *Session {
	return r.Context().Value(sessionContextKey{}).(*Session)
}

// clientAddress returns the address that a client's attempts are counted under.
// CLIENT_IP_HEADER names the header in which a proxy passes the real address. Only set it
// if the proxy refuses or replaces a header sent by the client, or the address can be faked.
func clientAddress(r *http.Request) string {
	ip, err := netip.ParseAddr(r.Header.Get(os.Getenv("CLIENT_IP_HEADER")))
	if err != nil {
		remote, _ := netip.ParseAddrPort(r.RemoteAddr)
		ip = remote.Addr()
	}
	ip = ip.Unmap()
	if ip.Is6() {
		// One IPv6 customer controls at least a /64, so single addresses would not limit anything
		network, _ := ip.Prefix(64)
		return network.String()
	}
	return ip.String()
}

// limitAttempts limits form submissions per client address, to slow down password guessing.
func limitAttempts(next http.HandlerFunc) http.HandlerFunc {
	var mu sync.Mutex
	var windowEnd time.Time
	attempts := map[string]int{}

	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			addr := clientAddress(r)
			mu.Lock()
			if now := time.Now(); now.After(windowEnd) {
				clear(attempts)
				windowEnd = now.Add(time.Minute)
			}
			attempts[addr]++
			blocked := attempts[addr] > maxAttemptsPerMinute
			mu.Unlock()
			if blocked {
				http.Error(w, "Too many attempts. Please wait a minute and try again.", http.StatusTooManyRequests)
				return
			}
		}
		next(w, r)
	}
}

// protect applies the rules that every page needs.
func protect(next http.Handler) http.Handler {
	next = http.NewCrossOriginProtection().Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Browsers must not keep pages that show passwords
		w.Header().Set("Cache-Control", "no-store")

		// Browsers share cookies between all ports of a host. Using 127.0.0.1 keeps ours away from other localhost apps.
		if host, port, _ := net.SplitHostPort(r.Host); host == "localhost" {
			http.Redirect(w, r, "//127.0.0.1:"+port+r.URL.RequestURI(), http.StatusTemporaryRedirect)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
		next.ServeHTTP(w, r)
	})
}

// entryHandler renders the entry page for user choice
func entryHandler(w http.ResponseWriter, r *http.Request) {
	renderTemplate(w, "entry", nil)
}

// registerHandler handles new user registration.
func registerHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.ParseForm()
		username := r.FormValue("username")
		password := r.FormValue("password")
		confirmPassword := r.FormValue("confirm_password")

		// Validate input
		if username == "" || password == "" || confirmPassword == "" {
			renderTemplate(w, "register", PageData{Error: "All fields are required."})
			return
		}

		if len(username) > maxUsernameLength {
			renderTemplate(w, "register", PageData{Error: fmt.Sprintf("Username must be at most %d characters long.", maxUsernameLength)})
			return
		}

		if password != confirmPassword {
			renderTemplate(w, "register", PageData{Error: "Passwords do not match."})
			return
		}

		if !util.PasswordStrength(password) {
			renderTemplate(w, "register", PageData{Error: "Password must be at least 8 characters long and include uppercase, lowercase, a digit, and a special character."})
			return
		}

		// Hash the password
		hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			log.Printf("Error hashing password for user %s: %v", username, err)
			renderTemplate(w, "register", PageData{Error: "Failed to process password. Please try again."})
			return
		}

		// Initialize user vault
		userVaultFileName := storage.GetVaultPath(username, "")
		userVaultPath := filepath.Join(usersDir, userVaultFileName)

		storeMu.Lock()
		defer storeMu.Unlock()

		// Create an empty vault for the new user
		if err := storage.CreateVault(userVaultPath, []byte(password)); errors.Is(err, fs.ErrExist) {
			log.Printf("Registration refused for %q: %s already exists", username, userVaultPath)
			renderTemplate(w, "register", PageData{Error: "Username already exists."})
			return
		} else if err != nil {
			log.Printf("Error initializing vault for new user %s: %v", username, err)
			renderTemplate(w, "register", PageData{Error: "Failed to initialize user vault. Please try again."})
			return
		}

		// Add user to users list and save
		if err := models.AddUser(username, string(hashedPassword), userVaultFileName, allUsersPath); err != nil {
			os.Remove(userVaultPath) // the empty vault created above
			if errors.Is(err, models.ErrUserExists) {
				renderTemplate(w, "register", PageData{Error: "Username already exists."})
				return
			}
			log.Printf("Error saving new user %s: %v", username, err)
			renderTemplate(w, "register", PageData{Error: "Failed to save user data."})
			return
		}
		log.Printf("New user '%s' registered and vault initialized at '%s'.", username, userVaultPath)
		http.Redirect(w, r, "/login?message="+url.QueryEscape("Registration successful. Please log in."), http.StatusSeeOther)
		return
	}
	renderTemplate(w, "register", nil)
}

// loginHandler handles the login process.
func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.ParseForm()
		username := r.FormValue("username")
		password := r.FormValue("password")

		log.Printf("Login attempt for user: %s", username)
		users, err := models.LoadUsers(allUsersPath)
		if err != nil {
			log.Printf("Failed to load users: %v", err)
			renderTemplate(w, "login", PageData{Error: "Failed to load user data. Please try again."})
			return
		}

		// Authenticate user credentials
		if !auth.AuthenticateUser(username, password, users) {
			log.Printf("Authentication failed for user %s", username)
			renderTemplate(w, "login", PageData{Error: "Invalid username or password."})
			return
		}

		user, err := models.FindUser(username, users)
		if err != nil || user == nil {
			renderTemplate(w, "login", PageData{Error: "Invalid username or password."})
			return
		}

		// Verify vault can be decrypted with provided password
		userVaultPath := filepath.Join(usersDir, user.VaultFileName)
		_, errLoad := storage.LoadVault(userVaultPath, []byte(password))
		if errLoad != nil {
			log.Printf("Failed to load/decrypt vault for user %s during login: %v", username, errLoad)
			renderTemplate(w, "login", PageData{Error: "Invalid password or corrupted vault. Please try again."})
			return
		}

		startSession(w, r, &Session{Username: username, VaultPath: userVaultPath, VaultPW: []byte(password)})

		log.Printf("User %s logged in successfully.", username)
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	// Handle GET request - show login form
	data := PageData{}
	if errMsg := r.URL.Query().Get("error"); errMsg != "" {
		data.Error = errMsg
	}
	if msg := r.URL.Query().Get("message"); msg != "" {
		data.Message = msg
	}
	renderTemplate(w, "login", data)
}

// logoutHandler clears the session and redirects to login.
func logoutHandler(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		sessionsMu.Lock()
		delete(sessions, cookie.Value)
		sessionsMu.Unlock()
	}
	setSessionCookie(w, r, "", -1)

	log.Printf("User logged out.")
	http.Redirect(w, r, "/login?message="+url.QueryEscape("Logged out successfully."), http.StatusSeeOther)
}

// dashboardHandler renders the dashboard with the list of credentials for the current user.
func dashboardHandler(w http.ResponseWriter, r *http.Request) {
	session := getSessionFromRequest(r)
	creds, err := storage.LoadVault(session.VaultPath, session.VaultPW)
	if err != nil {
		log.Printf("Dashboard handler failed to load vault for user %s: %v", session.Username, err)
		http.Redirect(w, r, "/login?error="+url.QueryEscape("Failed to load vault. Please re-login."), http.StatusSeeOther)
		return
	}
	// Render dashboard with credentials
	data := PageData{Credentials: creds}
	if errMsg := r.URL.Query().Get("error"); errMsg != "" {
		data.Error = errMsg
	}
	if msg := r.URL.Query().Get("message"); msg != "" {
		data.Message = msg
	}
	renderTemplate(w, "dashboard", data)
}

// addHandler handles the addition of new credentials for the current user.
func addHandler(w http.ResponseWriter, r *http.Request) {
	session := getSessionFromRequest(r)

	// Handle form submission
	if r.Method == http.MethodPost {
		r.ParseForm()
		site := r.FormValue("site")
		username := r.FormValue("username")
		password := r.FormValue("password")

		if site == "" || username == "" {
			data := PageData{
				Credential: &models.Credential{Site: site, Username: username},
				Error:      "Site and Username are required.",
			}
			renderTemplate(w, "add", data)
			return
		}

		// Load existing credentials to check for duplicates
		creds, err := storage.LoadVault(session.VaultPath, session.VaultPW)
		if err != nil {
			log.Printf("Add handler failed to load vault for user %s: %v", session.Username, err)
			http.Redirect(w, r, "/login?error="+url.QueryEscape("Failed to load vault. Please re-login."), http.StatusSeeOther)
			return
		}

		// Check for duplicate site
		for _, existingCred := range creds {
			if strings.EqualFold(existingCred.Site, site) {
				data := PageData{
					Credential: &models.Credential{Site: site, Username: username},
					Error:      fmt.Sprintf("A credential for site '%s' already exists.", site),
				}
				renderTemplate(w, "add", data)
				return
			}
		}

		if password == "" {
			password = util.GeneratePassword(16)
		}

		// Add the new credential
		newCred := models.Credential{
			Site:     site,
			Username: username,
			Password: password,
		}

		creds = append(creds, newCred)

		// Save the updated credentials
		if err := storage.SaveVault(session.VaultPath, creds, session.VaultPW); err != nil {
			log.Printf("Error saving vault after add for user %s: %v", session.Username, err)
			renderTemplate(w, "add", PageData{Credential: &newCred, Error: "Failed to save vault."})
			return
		}

		http.Redirect(w, r, "/dashboard?message="+url.QueryEscape(fmt.Sprintf("Credential for '%s' added successfully!", site)), http.StatusSeeOther)
		return
	}
	renderTemplate(w, "add", nil)
}

// confirmDeleteHandler renders a confirmation page for deleting a credential.
func confirmDeleteHandler(w http.ResponseWriter, r *http.Request) {
	session := getSessionFromRequest(r)
	vars := mux.Vars(r)
	siteToConfirm := vars["site"]
	if siteToConfirm == "" {
		http.Error(w, "Site parameter is missing for deletion confirmation.", http.StatusBadRequest)
		return
	}

	// Load current credentials
	creds, err := storage.LoadVault(session.VaultPath, session.VaultPW)
	if err != nil {
		http.Redirect(w, r, "/login?error="+url.QueryEscape("Failed to load vault. Please re-login."), http.StatusSeeOther)
		return
	}

	// Find the credential to confirm deletion
	cred := models.FindCredential(creds, siteToConfirm)
	if cred == nil {
		http.Error(w, "Credential not found for confirmation.", http.StatusNotFound)
		return
	}

	// Render confirmation page
	data := PageData{Credential: cred}
	renderTemplate(w, "confirm_delete", data)
}

// deleteHandler handles the deletion of credentials for the current user.
func deleteHandler(w http.ResponseWriter, r *http.Request) {
	session := getSessionFromRequest(r)
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	// Parse form to get the site to delete
	r.ParseForm()
	siteToDelete := r.FormValue("site")
	if siteToDelete == "" {
		http.Error(w, "Site parameter is missing in form for deletion.", http.StatusBadRequest)
		return
	}

	// Load current credentials
	creds, err := storage.LoadVault(session.VaultPath, session.VaultPW)
	if err != nil {
		http.Redirect(w, r, "/login?error="+url.QueryEscape("Failed to load vault. Please re-login."), http.StatusSeeOther)
		return
	}

	// Attempt to delete the credential
	var deleted bool
	creds, deleted = models.DeleteCredential(creds, siteToDelete)
	if !deleted {
		http.Redirect(w, r, "/dashboard?error="+url.QueryEscape(fmt.Sprintf("Credential for '%s' not found or already deleted.", siteToDelete)), http.StatusSeeOther)
		return
	}

	// Save the updated credentials
	if err := storage.SaveVault(session.VaultPath, creds, session.VaultPW); err != nil {
		log.Printf("Error saving vault after deletion for user %s: %v", session.Username, err)
		http.Redirect(w, r, "/dashboard?error="+url.QueryEscape("Failed to save vault after deletion."), http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, "/dashboard?message="+url.QueryEscape(fmt.Sprintf("Credential for '%s' deleted successfully.", siteToDelete)), http.StatusSeeOther)
}

// updateHandler handles the update of existing credentials for the current user.
func updateHandler(w http.ResponseWriter, r *http.Request) {
	session := getSessionFromRequest(r)
	vars := mux.Vars(r)
	oldSite := vars["site"]

	creds, err := storage.LoadVault(session.VaultPath, session.VaultPW)
	if err != nil {
		http.Redirect(w, r, "/login?error="+url.QueryEscape("Failed to load vault. Please re-login."), http.StatusSeeOther)
		return
	}

	// Handle form submission
	if r.Method == http.MethodPost {
		r.ParseForm()
		siteToFind := r.FormValue("original_site")
		if siteToFind == "" {
			siteToFind = oldSite
		}

		newSite := r.FormValue("site")
		newUsername := r.FormValue("username")
		newPassword := r.FormValue("password")

		if newSite == "" || newUsername == "" {
			credToDisplay := models.FindCredential(creds, siteToFind)
			renderTemplate(w, "update", PageData{Credential: credToDisplay, Error: "Site and Username cannot be empty."})
			return
		}

		foundIndex := -1
		for i, cred := range creds {
			if strings.EqualFold(cred.Site, siteToFind) {
				foundIndex = i
				break
			}
		}

		if foundIndex == -1 {
			http.Error(w, "Credential to update not found.", http.StatusNotFound)
			return
		}

		// Determine the password to save
		passwordToSave := creds[foundIndex].Password
		if newPassword != "" {
			passwordToSave = newPassword
		}

		// Check for site name conflicts if the site name has changed
		if strings.EqualFold(newSite, siteToFind) {
			creds[foundIndex].Username = newUsername
			creds[foundIndex].Password = passwordToSave
		} else {
			for i, cred := range creds {
				if i != foundIndex && strings.EqualFold(cred.Site, newSite) {
					credToDisplay := models.FindCredential(creds, siteToFind)
					renderTemplate(w, "update", PageData{Credential: credToDisplay, Error: fmt.Sprintf("New site name '%s' conflicts with another existing credential.", newSite)})
					return
				}
			}
			// No conflicts, proceed with update
			creds[foundIndex].Site = newSite
			creds[foundIndex].Username = newUsername
			creds[foundIndex].Password = passwordToSave
		}

		// Save the updated credentials
		if err := storage.SaveVault(session.VaultPath, creds, session.VaultPW); err != nil {
			log.Printf("Error saving vault after update for user %s: %v", session.Username, err)
			renderTemplate(w, "update", PageData{Credential: &creds[foundIndex], Error: "Failed to save vault after update."})
			return
		}
		http.Redirect(w, r, "/dashboard?message="+url.QueryEscape(fmt.Sprintf("Credential for '%s' updated successfully!", newSite)), http.StatusSeeOther)
		return
	}

	// Render the update form with existing credential data
	cred := models.FindCredential(creds, oldSite)
	if cred == nil {
		http.Error(w, "Credential not found", http.StatusNotFound)
		return
	}
	renderTemplate(w, "update", PageData{Credential: cred})
}

// apiList returns the list of credentials for the current user in JSON format.
func apiList(w http.ResponseWriter, r *http.Request) {
	session := getSessionFromRequest(r)
	creds, err := storage.LoadVault(session.VaultPath, session.VaultPW)
	if err != nil {
		http.Error(w, "Failed to load vault.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(creds); err != nil {
		http.Error(w, "Failed to encode credentials", http.StatusInternalServerError)
	}
}

// openbrowser tries to open the URL in a browser, depending on the OS.
func openbrowser(url string) error {
	var err error
	switch runtime.GOOS {
	case "linux":
		err = exec.Command("xdg-open", url).Start()
	case "windows":
		err = exec.Command("cmd", "/c", "start", "", url).Start()
	case "darwin":
		err = exec.Command("open", url).Start()
	default:
		err = fmt.Errorf("unsupported platform")
	}
	return err
}

// newHandler sets up the router and routes.
func newHandler() http.Handler {
	router := mux.NewRouter()

	router.HandleFunc("/", entryHandler)      // Show entry page
	router.HandleFunc("/entry", entryHandler) // Alternative route
	router.HandleFunc("/register", limitAttempts(registerHandler))
	router.HandleFunc("/login", limitAttempts(loginHandler))
	router.HandleFunc("/logout", logoutHandler).Methods("POST")

	authenticatedRouter := router.PathPrefix("/").Subrouter()
	authenticatedRouter.Use(isAuthenticated)

	authenticatedRouter.HandleFunc("/dashboard", dashboardHandler)
	authenticatedRouter.HandleFunc("/add", addHandler)
	authenticatedRouter.HandleFunc("/update/{site}", updateHandler)
	authenticatedRouter.HandleFunc("/confirm-delete/{site}", confirmDeleteHandler)
	authenticatedRouter.HandleFunc("/delete", deleteHandler).Methods("POST")
	authenticatedRouter.HandleFunc("/api/creds", apiList).Methods("GET")
	return protect(router)
}

func main() {
	// Only this computer can connect, unless LISTEN_HOST says otherwise (the Docker image needs that)
	host := os.Getenv("LISTEN_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	server := &http.Server{
		Addr:         net.JoinHostPort(host, "8080"),
		Handler:      newHandler(),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  time.Minute,
	}
	go func() {
		log.Println("Server running at http://127.0.0.1:8080")
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failed to start: %v", err)
		}
	}()

	// Wait a moment for the server to be ready
	time.Sleep(1 * time.Second)

	// Automatically open the web browser to the correct URL
	log.Println("Attempting to open browser...")
	if err := open.Start("http://127.0.0.1:8080"); err != nil {
		log.Printf("Failed to open browser: %v", err)
	}

	// Use a blocking call to keep the main function from exiting
	// since the server is now running in a separate goroutine.
	select {}
}
