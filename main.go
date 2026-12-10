package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/m0jik/recipe_website/internal/config"
	"github.com/m0jik/recipe_website/internal/services"
	"github.com/m0jik/recipe_website/internal/sqlite"
	"golang.org/x/crypto/argon2"
)

var functions = template.FuncMap{
	"urlquery": url.QueryEscape,
	"tagurl":   tagURL,
	"hastag":   hasTag,
}

const cookieName = "session_id"

type App struct {
	DB        *sqlx.DB
	Cfg       *config.Config
	Users     *services.UserServiceV1
	Recipes   *services.RecipeServiceV1
	Email     services.EmailSender
	Images    *services.ImageService
	Shopping  *services.ShoppingListService
	Pantry    *services.PantryService
	CookBook  *services.CookBookService
	Templates map[string]*template.Template
}

type PageData struct {
	UserID          string
	Recipes         []services.RecipeV1
	Query           string
	SelectedTags    []string
	MaxTime         int
	PresetTagGroups []services.PresetTagGroup
}

type CookingModeStep struct {
	RecipeID     int64
	RecipeTitle  string
	OriginalStep int
	Instruction  string
	Notes        string
	Ingredients  []services.RecipeStepIngredientV1
}

type RecipePageData struct {
	PageData

	CreatorID           string
	Added               bool
	Bookmarked          bool
	PrimaryName         string
	VariantName         string
	Description         string
	ImageURL            string
	Ingredients         []services.IngredientV1
	Steps               []services.RecipeStepV1
	StepIngredients     []services.RecipeStepIngredientV1
	CreatorUsername     string
	Servings            int
	PrepTimeMinutes     int
	Tags                []string
	Versions            []services.RecipeVersionV1
	RestoredVersion     int
	StepIndex           int
	StepNumber          int
	TotalSteps          int
	PreviousStep        int
	NextStep            int
	HasPrevious         bool
	HasNext             bool
	IsMultiRecipe       bool
	SessionID           string
	SessionRecipes      []RecipePageData
	CombinedIngredients []services.IngredientV1
	OrderedSteps        []CookingModeStep
}

type PageOneData struct {
	PageData

	PrimaryName string
	VariantName string
	Description string
	Servings    int
	PrepTime    int
}

type PageTwoData struct {
	PageData

	PrimaryName     string
	VariantName     string
	Image           string
	Description     string
	Tags            []string
	Servings        string
	PrepTimeMinutes string
	Ingredients     []services.IngredientV1
	Steps           []services.RecipeStepV1
	StepIngredients []services.RecipeStepIngredientV1
}

func main() {
	log.Println("Loading config...")
	cfg, err := config.Load("config.json")
	log.Println("Config loaded.")
	if err != nil {
		log.Printf("config load error: %v", err)
		return
	}

	log.Println("Opening DB...")
	db, err := sqlite.New(cfg.DatabasePath)
	log.Println("DB opened.")

	if err != nil {
		log.Printf("db open error: %v", err)
		return
	}

	// defer db.Close()
	defer func() {
		if err := db.Close(); err != nil {
			log.Println("Error closing DB:", err)
		}
	}()

	log.Println("Running migrations...")
	if err := sqlite.Migrate(db); err != nil {
		log.Printf("db init error: %v", err)
		return
	}
	log.Println("Migrations complete.")

	emailSender, err := buildEmailSender(cfg)
	if err != nil {
		log.Printf("email setup error: %v", err)
		return
	}

	log.Println("Loading templates...")
	templates, err := newTemplateCache()
	if err != nil {
		log.Printf("template error: %v", err)
		return
	}

	app := &App{
		DB:        db,
		Cfg:       cfg,
		Users:     services.NewUserService(db),
		Recipes:   services.NewRecipeService(db),
		Email:     emailSender,
		Images:    services.NewImageService(&services.LocalStore{Dir: "uploads"}),
		Shopping:  services.NewShoppingListService(db),
		Pantry:    services.NewPantryService(db),
		CookBook:  services.NewCookBookService(db),
		Templates: templates,
	}

	log.Println("Setting up handlers...")
	mux := http.NewServeMux()
	mux.HandleFunc("/v1", app.handleIndex) // Implement versioning
	mux.HandleFunc("/users/v1/register", app.handleRegister)
	mux.HandleFunc("/users/v1/login", app.handleLogin)
	mux.HandleFunc("/users/v1/logout", app.handleLogout)
	mux.HandleFunc("/users/v1/request_reset", app.handleRequestReset)
	mux.HandleFunc("/users/v1/reset", app.handleReset)
	mux.HandleFunc("/users/v1/verify", app.handleVerifyEmail)

	// Recipe
	mux.HandleFunc("/recipes/v1/new", app.createNewRecipe)
	mux.HandleFunc("/recipes/v1/ingredient-row", app.handleIngredientRows)
	mux.HandleFunc("/recipes/v1/step-ingredient-row", app.handleStepIngredientRows)
	mux.HandleFunc("/recipes/v1/step-row", app.handleStepRow)
	mux.HandleFunc("/recipes/v1/tag-row", app.handleTagRows)
	mux.HandleFunc("/recipes/v1/submit", app.handleSubmit)
	mux.HandleFunc("/recipes/v1/myRecipe", app.handleMyRecipes)
	mux.HandleFunc("/recipes/v1/", app.handleRecipe)

	//Print Mode
	mux.HandleFunc("/print-mode/v1/", app.handlePrintMode)

	//Recipe Edit
	mux.HandleFunc("POST /recipes/v1/delete-recipe/", app.handleDeleteRecipe)
	mux.HandleFunc("GET /recipes/v1/edit-recipe", app.handleEditRecipe)
	mux.HandleFunc("GET /recipes/v1/edit-recipe/version", app.handleRecipeVersion)
	mux.HandleFunc("POST /recipes/v1/save-recipe/", app.handleSaveRecipe)
	mux.HandleFunc("POST /recipes/v1/image-preview", app.handleImagePreview)

	//Shopping List
	mux.HandleFunc("GET /shopping-list/v1/", app.handleShoppingList)
	mux.HandleFunc("POST /shopping-list/v1/add", app.handleShoppingListAdd)
	mux.HandleFunc("DELETE /shopping-list/v1/remove-recipe", app.handleShoppingListRemoveRecipe)
	mux.HandleFunc("POST /shopping-list/v1/check", app.handleShoppingListCheck)
	mux.HandleFunc("POST /shopping-list/v1/check-all", app.handleShoppingListCheckAll)
	mux.HandleFunc("POST /shopping-list/v1/qty", app.handleShoppingListQty)
	mux.HandleFunc("POST /shopping-list/v1/filter", app.handleShoppingListFilter)
	mux.HandleFunc("POST /shopping-list/v1/to-pantry", app.handleShoppingListToPantry)

	//Pantry
	mux.HandleFunc("POST /pantry/v1/add", app.handlePantryAdd)
	mux.HandleFunc("DELETE /pantry/v1/remove", app.handlePantryRemove)
	mux.HandleFunc("GET /pantry/v1/{$}", app.handlePantry)

	//Cook Book
	mux.HandleFunc("GET /cookbook/v1", app.handleCookBook)
	mux.HandleFunc("POST /cookbook/v1/add", app.handleCookBookAdd)
	mux.HandleFunc("DELETE /cookbook/v1/remove", app.handleCookBookRemove)

	//Cooking Mode
	mux.HandleFunc("/cooking-mode/v1/", app.handleCookingMode)
	mux.HandleFunc("/cooking-mode/steps/v1/", app.handleCookingModeSteps)

	// Multiple recipe planning and sessions
	// mux.HandleFunc("/cooking-mode/multiple", app.handleMultipleCookingMode)
	// mux.HandleFunc("/cooking-mode/session/{id}", app.handleCookingSession)
	// mux.HandleFunc("/cooking-mode/session/{id}/steps", app.handleCookingSessionSteps)

	// path
	mux.Handle("/uploads/", http.StripPrefix("/uploads/", http.FileServer(http.Dir("uploads"))))

	// Css
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

	mux.HandleFunc("/", app.handleIndex)
	log.Println("Handlers set up.")

	srv := &http.Server{
		Addr:    ":8080",
		Handler: mux,
	}

	log.Println("Starting server goroutine...")
	go func() {
		log.Println("Calling ListenAndServe...")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("server error: %v", err)
		}
		log.Println("ListenAndServe successfully called.")
	}()
	log.Println("Server goroutine started.")

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	log.Println("Waiting for shutdown signal...")
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("server shutdown error: %v", err)
	}
}

func newTemplateCache() (map[string]*template.Template, error) {
	cache := map[string]*template.Template{}

	pages, err := filepath.Glob("./templates/page/*.html")
	if err != nil {
		return nil, err
	}

	if len(pages) == 0 {
		return nil, errors.New("no templates found in ./templates/page: run the server from the project folder")
	}

	for _, page := range pages {
		name := filepath.Base(page)

		ts, err := template.New(name).Funcs(functions).ParseFiles("./templates/index.html")

		if err != nil {
			return nil, err
		}

		ts, err = ts.ParseGlob("./templates/partials/*.html")
		if err != nil {
			return nil, err
		}

		ts, err = ts.ParseFiles(page)
		if err != nil {
			return nil, err
		}

		cache[name] = ts
	}
	return cache, nil
}

func buildEmailSender(cfg *config.Config) (services.EmailSender, error) {
	switch strings.ToLower(cfg.Email.Provider) {
	case "", "smtp":
		return services.NewSMTPEmail(
			cfg.Email.SMTP.Host,
			cfg.Email.SMTP.Port,
			cfg.Email.SMTP.From,
			cfg.Email.SMTP.Password,
		), nil
	// case "noop":
	// 	return services.NoopEmail{}, nil
	default:
		return nil, errors.New("unsupported email provider: " + cfg.Email.Provider)
	}
}

// func newUserLoginFunction(stuffTheFunctionNeeds string) http.HandlerFunc {
// 	return func(httpResponseWriter http.ResponseWriter, httpRequest *http.Request) {

// 	}
// }

func hashPasswordArgon2id(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	memory := uint32(64 * 1024)
	iterations := uint32(3)
	parallelism := uint8(2)
	keyLen := uint32(32)

	hash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, keyLen)

	encoded := base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(hash)

	return encoded, nil
}

func verifyPasswordArgon2id(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 2 {
		return false
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}

	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}

	memory := uint32(64 * 1024)
	iterations := uint32(3)
	parallelism := uint8(2)
	keyLen := uint32(32)

	actualHash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, keyLen)

	return subtle.ConstantTimeCompare(actualHash, expectedHash) == 1
}

/*
func initDB(db *sql.DB) error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS usersV1 (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			expires_at DATETIME NOT NULL,
			FOREIGN KEY(user_id) REFERENCES users(id)
		);`,
	}
	for _, q := range queries {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}
*/

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	var userID string

	if uid, ok := a.getUserIDFromSession(r); ok {
		// row := a.DB.QueryRow("SELECT username FROM usersV1 WHERE id = ?", uid)
		// if err := row.Scan(&username); err != nil {
		// 	username = ""
		// }
		userID = string(uid)
		_, err := a.Users.GetUsernameByID(uid)
		if err != nil {
			http.Error(w, "Invalid session", http.StatusInternalServerError)
			return
		}
	}

	query := r.URL.Query().Get("query")
	tags := normalizeTagFilters(r.URL.Query()["tag"])
	maxTime, _ := strconv.Atoi(r.URL.Query().Get("max_time"))
	if maxTime < 0 {
		maxTime = 0
	}

	var recipes []services.RecipeV1
	var err error

	if query != "" || len(tags) > 0 || maxTime > 0 {
		recipes, err = a.Recipes.Search(query, tags, maxTime) // filtered results
	} else {
		recipes, err = a.Recipes.GetAllRecipes() // all recipes
	}

	if err != nil {
		log.Printf("Error loading recipes: %v", err)
		http.Error(w, "Failed to load recipes", http.StatusInternalServerError)
		return
	}

	data := PageData{
		UserID:          userID,
		Recipes:         recipes,
		Query:           query,
		SelectedTags:    tags,
		MaxTime:         maxTime,
		PresetTagGroups: services.PresetTagGroups,
	}

	err = a.Templates["home.html"].ExecuteTemplate(w, "index", data)

	if err != nil {
		log.Printf("Error rendering index template: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func normalizeTagFilters(tags []string) []string {
	result := make([]string, 0, len(tags))
	seen := make(map[string]struct{})
	for _, tag := range tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" {
			continue
		}
		if _, exists := seen[tag]; exists {
			continue
		}
		seen[tag] = struct{}{}
		result = append(result, tag)
	}
	return result
}

func hasTag(tag string, selected []string) bool {
	for _, selectedTag := range selected {
		if tag == selectedTag {
			return true
		}
	}
	return false
}

func tagURL(tag string, selected []string, query string) string {
	values := url.Values{}
	if query != "" {
		values.Set("query", query)
	}

	removed := false
	for _, selectedTag := range selected {
		if selectedTag == tag {
			removed = true
			continue
		}
		values.Add("tag", selectedTag)
	}
	if !removed {
		values.Add("tag", tag)
	}
	if values.Encode() == "" {
		return "/"
	}
	return "/?" + values.Encode()
}

func (a *App) handleRegister(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		PageData := PageData{
			PresetTagGroups: services.PresetTagGroups,
		}
		err := a.Templates["register.html"].ExecuteTemplate(w, "index", PageData)
		if err != nil {
			log.Printf("Error rendering register template: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		return
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		username := r.FormValue("username")
		email := normalizeEmail(r.FormValue("email"))
		pass := r.FormValue("password")
		confirmPass := r.FormValue("confirm_password")
		if pass != confirmPass {
			http.Error(w, "passwords do not match", http.StatusBadRequest)
			return
		}
		if username == "" || pass == "" || email == "" || confirmPass == "" {
			http.Error(w, "username, email, password, and confirm password required", http.StatusBadRequest)
			return
		}
		if !a.Users.ValidPassword(pass) {
			http.Error(w, "password must be at least 8 characters and contain a number, uppercase letter, and lowercase letter", http.StatusBadRequest)
			return
		}
		if !strings.Contains(email, "@") {
			http.Error(w, "invalid email", http.StatusBadRequest)
			return
		}
		hash, err := hashPasswordArgon2id(pass)
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		// _, err = a.DB.Exec("INSERT INTO usersV1(username, password_hash) VALUES (?, ?)", username, string(hash))
		// if err := a.Users.CreateUser(username, email, hash); err != nil {
		// 	http.Error(w, "could not create user", http.StatusInternalServerError)
		// 	return
		// }

		userID, err := a.Users.CreateUser(username, email, hash)
		if err != nil {
			if errors.Is(err, services.ErrUserExists) {
				http.Error(w, "username already taken", http.StatusBadRequest)
				return
			}
			http.Error(w, "could not create user", http.StatusInternalServerError)
			return
		}

		token, err := generateSessionID()
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}

		expires := time.Now().Add(24 * time.Hour)

		err = a.Users.CreateEmailVerification(userID, token, expires.Format(time.RFC3339))
		if err != nil {
			http.Error(w, "could not create email verification", http.StatusInternalServerError)
			return
		}

		verifyLink := a.Cfg.BaseURL + "/users/v1/verify?token=" + token

		go func() {
			body, err := buildVerificationEmail(username, verifyLink)
			if err != nil {
				log.Printf("email template render failed for %s: %v", email, err)
				body = "Verify your account: " + verifyLink
			}
			err = a.Email.Send(email, "Verify your account", body)
			if err != nil {
				log.Printf("email send failed to %s: %v", email, err)
			}
		}()

		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		PageData := PageData{
			PresetTagGroups: services.PresetTagGroups,
		}
		err := a.Templates["login.html"].ExecuteTemplate(w, "index", PageData)
		if err != nil {
			log.Printf("Error rendering login template: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		return
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		email := normalizeEmail(r.FormValue("email"))
		pass := r.FormValue("password")
		var id string
		var hash string
		// row := a.DB.QueryRow("SELECT id, password_hash FROM usersV1 WHERE username = ?", username)

		id, hash, err := a.Users.GetUserCredentials(email)
		if err != nil {
			http.Error(w, "Invalid credentials", http.StatusUnauthorized)
			return
		}

		//if err := row.Scan(&id, &hash); err != nil {
		//	http.Error(w, "invalid credentials", http.StatusUnauthorized)
		//	return
		//}
		if !verifyPasswordArgon2id(pass, hash) {
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}

		verified, _ := a.Users.IsUserVerified(id)
		if !verified {
			http.Error(w, "please verify your email", http.StatusForbidden)
			return
		}

		sessionID, err := generateSessionID()
		if err != nil {
			http.Error(w, "could not generate session ID", http.StatusInternalServerError)
			return
		}
		expires := time.Now().Add(time.Duration(a.Cfg.SessionLifetimeHours) * time.Hour) // Uses session lifetime set in config.go
		//_, err = a.DB.Exec("INSERT INTO sessionsV1(id, user_id, expires_at) VALUES (?, ?, ?)", sessionID, id, expires.Format(time.RFC3339))

		if err := a.Users.CreateSession(sessionID, id, expires.Format(time.RFC3339)); err != nil {
			http.Error(w, "could not create session", http.StatusInternalServerError)
			return
		}

		//if err != nil {
		//	http.Error(w, "server error", http.StatusInternalServerError)
		//	return
		//}
		c := &http.Cookie{
			Name:     cookieName,
			Value:    sessionID,
			Path:     "/",
			HttpOnly: true,
			Secure:   false, // set true when using HTTPS
			Expires:  expires,
		}
		http.SetCookie(w, c)
		http.Redirect(w, r, "/v1", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(cookieName)
	if err == nil {
		// a.DB.Exec("DELETE FROM sessionsV1 WHERE id = ?", c.Value)

		if err := a.Users.DeleteSession(c.Value); err != nil {
			http.Error(w, "could not delete session", http.StatusInternalServerError)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     cookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			MaxAge:   -1,
		})
	}
	http.Redirect(w, r, "/v1", http.StatusSeeOther)
}

func (a *App) handleRequestReset(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		PageData := PageData{
			PresetTagGroups: services.PresetTagGroups,
		}
		err := a.Templates["request_reset.html"].ExecuteTemplate(w, "index", PageData)
		if err != nil {
			log.Printf("Error rendering request_reset template: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		return
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		email := normalizeEmail(r.FormValue("email"))
		// var id int
		// row := a.DB.QueryRow("SELECT id FROM usersV1 WHERE username = ?", username)
		// if err := row.Scan(&id); err != nil {
		//  	http.Error(w, "user not found", http.StatusNotFound)
		//  	return
		// }
		id, err := a.Users.GetUserIDByEmail(email)
		if err != nil {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		token, err := generateToken()
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		expires := time.Now().Add(15 * time.Minute)
		// _, err = a.DB.Exec("INSERT INTO passResetV1(user_id, token, expires_at) VALUES (?, ?, ?)", id, token, expires.Format(time.RFC3339))
		// if err != nil {
		//	  http.Error(w, "server error", http.StatusInternalServerError)
		//	  return
		// }
		if err := a.Users.CreatePasswordReset(id, token, expires.Format(time.RFC3339)); err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		resetLink := a.Cfg.BaseURL + "/users/v1/reset?token=" + token
		// w.Write([]byte("Reset link: " + resetLink))
		go func() {
			body, err := buildPasswordResetEmail(resetLink)
			if err != nil {
				log.Printf("email template render failed for %s: %v", email, err)
				body = "Reset your password: " + resetLink
			}
			err = a.Email.Send(email, "Password Reset Request", body)
			if err != nil {
				log.Printf("email send failed to %s: %v", email, err)
			}
		}()
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) handleReset(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		token := r.URL.Query().Get("token")
		err := a.Templates["reset.html"].ExecuteTemplate(w, "index", map[string]string{"Token": token})
		if err != nil {
			log.Printf("Error rendering reset template: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		return
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		token := r.FormValue("token")
		newPassword := r.FormValue("password")
		confirmPassword := r.FormValue("confirm_password")
		if token == "" || newPassword == "" || confirmPassword == "" {
			http.Error(w, "token and new password required", http.StatusBadRequest)
			return
		}
		if newPassword != confirmPassword {
			http.Error(w, "passwords do not match", http.StatusBadRequest)
			return
		}
		if !a.Users.ValidPassword(newPassword) {
			http.Error(w, "password must be at least 8 characters and contain a number, uppercase letter, and lowercase letter", http.StatusBadRequest)
			return
		}
		// var id int
		// var expiresStr string
		// row := a.DB.QueryRow("SELECT user_id, expires_at FROM passResetV1 WHERE token = ?", token)
		// if err := row.Scan(&id, &expiresStr); err != nil {
		// 	http.Error(w, "user not found", http.StatusNotFound)
		// 	return
		// }
		id, expiresStr, err := a.Users.GetPasswordReset(token)
		if err != nil {
			http.Error(w, "invalid token", http.StatusNotFound)
			return
		}
		exp, err := time.Parse(time.RFC3339, expiresStr)
		if err != nil || time.Now().After(exp) {
			http.Error(w, "token expired", http.StatusUnauthorized)
			return
		}
		hash, err := hashPasswordArgon2id(newPassword)
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		// _, err = a.DB.Exec("UPDATE usersV1 SET password_hash = ? WHERE id = ?", hash, id)
		// if err != nil {
		//  	http.Error(w, "server error", http.StatusInternalServerError)
		//  	return
		// }
		if err := a.Users.UpdatePassword(id, hash); err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		// _, err = a.DB.Exec("DELETE FROM passResetV1 WHERE token = ?", token)
		// if err != nil {
		//  	http.Error(w, "server error", http.StatusInternalServerError)
		//  	return
		// }
		if err := a.Users.DeletePasswordReset(token); err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) getUserIDFromSession(r *http.Request) (string, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", false
	}

	var userID string
	var expiresStr string
	//err = a.DB.QueryRow(
	//	"SELECT user_id, expires_at FROM sessionsV1 WHERE id = ?",
	//	c.Value,
	//).Scan(&userID, &expiresStr)

	userID, expiresStr, err = a.Users.GetUserID(c.Value)
	if err != nil {
		return "", false
	}

	exp, err := time.Parse(time.RFC3339, expiresStr)
	if err != nil {
		// a.DB.Exec("DELETE FROM sessionsV1 WHERE id = ?", c.Value)
		log.Printf("Initial error: %v", err)
		err = a.Users.DeleteSession(c.Value)
		if err != nil {
			log.Printf("Error deleting session: %v", err)
		}
		return "", false
	}

	if time.Now().After(exp) {
		// a.DB.Exec("DELETE FROM sessionsV1 WHERE id = ?", c.Value)
		err := a.Users.DeleteSession(c.Value)
		if err != nil {
			log.Printf("Error deleting session: %v", err)
		}
		return "", false
	}

	return userID, true
}

func generateSessionID() (string, error) { // sessions only
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (a *App) handleMyRecipes(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
		return
	}
	recipes, err := a.Recipes.GetRecipesByUser(userID)
	if err != nil {
		log.Printf("Error getting recipes for user %s: %v", userID, err)
		http.Error(w, "could not load recipes", http.StatusInternalServerError)
		return
	}

	data := PageData{
		UserID:          string(userID),
		Recipes:         recipes,
		PresetTagGroups: services.PresetTagGroups,
	}

	err = a.Templates["myRecipes.html"].ExecuteTemplate(w, "index", data)

	if err != nil {
		log.Printf("Error rendering template: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func (a *App) createNewRecipe(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		uid, ok := a.getUserIDFromSession(r)
		if ok {
			_, err := a.Users.GetUsernameByID(uid)
			if err != nil {
				http.Error(w, "Invalid session", http.StatusInternalServerError)
				return
			}
		}

		data := PageOneData{
			PageData: PageData{
				UserID:          string(uid),
				PresetTagGroups: services.PresetTagGroups,
			},
		}

		err := a.Templates["pageOne.html"].ExecuteTemplate(w, "index", data)

		if err != nil {
			log.Printf("Error rendering pageOne template: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	case http.MethodPost:
		a.handleNewRecipePost(w, r)
	}
}

func (a *App) handleNewRecipePost(w http.ResponseWriter, r *http.Request) {
	uid, ok := a.getUserIDFromSession(r)
	if ok {
		_, err := a.Users.GetUsernameByID(uid)
		if err != nil {
			http.Error(w, "Invalid session", http.StatusInternalServerError)
			return
		}
	}

	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, "could not parse form", http.StatusBadRequest)
		return
	}

	var imagePath string

	file, header, err := r.FormFile("myfile")
	if err == nil {
		defer func() {
			if err := file.Close(); err != nil {
				log.Println("Error closing file:", err)
			}
		}()
		imagePath, err = a.Images.Process(file, header)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	pageData := PageTwoData{
		PageData: PageData{
			UserID:          string(uid),
			PresetTagGroups: services.PresetTagGroups,
		},

		PrimaryName:     r.FormValue("primary_name"),
		VariantName:     r.FormValue("variant_name"),
		Description:     r.FormValue("description"),
		Image:           imagePath,
		Tags:            r.Form["tags"],
		Servings:        r.FormValue("servings"),
		PrepTimeMinutes: r.FormValue("prep_time_minutes"),
	}

	err = a.Templates["pageTwo.html"].ExecuteTemplate(w, "index", pageData)

	if err != nil {
		log.Printf("Error rendering pageTwo template: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func (a *App) handleIngredientRows(w http.ResponseWriter, r *http.Request) {
	err := a.Templates["pageTwo.html"].ExecuteTemplate(w, "ingredient-row", services.IngredientV1{
		Name:    r.URL.Query().Get("name"),
		Aliases: r.URL.Query()["aliases"],
		Amount:  r.URL.Query().Get("qty"),
		Unit:    r.URL.Query().Get("unit"),
	})
	if err != nil {
		log.Printf("Error rendering ingredient row: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func (a *App) handleStepIngredientRows(w http.ResponseWriter, r *http.Request) {

	err := a.Templates["pageTwo.html"].ExecuteTemplate(w, "step-ingredient-row", map[string]string{
		"Ingredient": r.URL.Query().Get("step_ingredient"),
	})
	if err != nil {
		log.Printf("Error rendering step ingredient row: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func (a *App) handleStepRow(w http.ResponseWriter, r *http.Request) {

	err := a.Templates["pageTwo.html"].ExecuteTemplate(w, "step-row", map[string]any{
		"Instruction": r.URL.Query().Get("step"),
		"Note":        r.URL.Query().Get("note"),
		"Ingredients": strings.Split(r.URL.Query().Get("step_ingredients"), ","),
	})
	if err != nil {
		log.Printf("Error rendering step row: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func (a *App) handleTagRows(w http.ResponseWriter, r *http.Request) {
	tag := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("tag")))
	for _, presetTag := range services.PresetTags {
		if tag == presetTag {
			err := a.Templates["pageOne.html"].ExecuteTemplate(w, "tag-row", tag)

			if err != nil {
				log.Printf("Error rendering tag row: %v", err)
				http.Error(w, "Error rendering tag row", http.StatusInternalServerError)
			}
			return
		}
	}
	if tag != "" {
		http.Error(w, "invalid tag", http.StatusBadRequest)
	}
}

func (a *App) handleSubmit(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "could not parse form", http.StatusBadRequest)
			return
		}

		userID, ok := a.getUserIDFromSession(r)
		if !ok {
			http.Error(w, "not logged in", http.StatusUnauthorized)
			return
		}

		servings, _ := strconv.Atoi(r.FormValue("servings"))
		prepTimeMinutes, _ := strconv.Atoi(r.FormValue("prep_time_minutes"))

		// needs to be fixed becasue
		// - bachSaveIngredients and BatchSaveSteps commits the instant it runs (no transaction wrapping any of this)
		err := a.Recipes.CreateRecipe(r.FormValue("image"), r.FormValue("primary_name"), r.FormValue("variant_name"), userID, r.FormValue("description"), servings, prepTimeMinutes)
		if err != nil {
			http.Error(w, "could not create recipe", http.StatusInternalServerError)
			return
		}
		if err := a.Recipes.SaveTags(a.Recipes.DB, r.FormValue("primary_name"), r.FormValue("variant_name"), userID, r.Form["tags"]); err != nil {
			http.Error(w, "could not save tags", http.StatusInternalServerError)
			return
		}

		versionID, err := a.Recipes.GetLatestVersionID(a.Recipes.DB, r.FormValue("primary_name"), r.FormValue("variant_name"), userID)
		if err != nil {
			http.Error(w, "could not get version", http.StatusInternalServerError)
			return
		}

		// fails partway through ( some ingredients row may already be commited)
		if err := a.Recipes.BatchSaveIngredients(versionID, r.Form["ingredient_name"], r.Form["ingredient_qty"], r.Form["ingredient_unit"], r.FormValue("primary_name"), r.FormValue("variant_name"), userID); err != nil {
			http.Error(w, "could not save ingredients", http.StatusInternalServerError)
			return
		}

		if err := a.Recipes.BatchSaveSteps(versionID, r.Form["step_instruction"], r.Form["step_note"], r.Form["step_ingredients"], r.FormValue("primary_name"), r.FormValue("variant_name"), userID); err != nil {
			http.Error(w, "could not save steps", http.StatusInternalServerError)
			return
		}

		http.Redirect(w, r, "/v1", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		token := r.URL.Query().Get("token")
		if token == "" {
			http.Error(w, "token required", http.StatusBadRequest)
			return
		}
		err := a.Users.VerifyEmail(token)
		if err != nil {
			http.Error(w, "invalid or expired token", http.StatusBadRequest)
			return
		}
		err = a.Users.DeleteEmailVerification(token)
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) handleRecipe(w http.ResponseWriter, r *http.Request) {
	sessionUserID, loggedIn := a.getUserIDFromSession(r)
	if loggedIn {
		_, err := a.Users.GetUsernameByID(sessionUserID)
		if err != nil {
			http.Error(w, "Invalid session", http.StatusInternalServerError)
			return
		}
	}
	primaryName := r.URL.Query().Get("primary_name")
	variantName := r.URL.Query().Get("variant_name")
	creatorID := r.URL.Query().Get("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	data, recipeCreatorID, err := a.Recipes.GetRecipeForView(primaryName, variantName, creatorID)
	if err != nil {
		http.Error(w, "Recipe not found", http.StatusNotFound)
		return
	}

	added := false
	bookmarked := false
	if loggedIn {
		added, err = a.Shopping.HasRecipe(sessionUserID, primaryName, variantName, creatorID)
		if err != nil {
			log.Printf("Error checking shopping list for recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		bookmarked, err = a.CookBook.HasRecipe(sessionUserID, primaryName, variantName, creatorID)
		if err != nil {
			log.Printf("Error checking cookbook for recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	}

	creatorusername, err := a.Users.GetUsernameByID(string(recipeCreatorID))
	if err != nil {
		creatorusername = "Unknown"
	}

	//TODO: Silvia & Kyle for this one (probably). Currently, whenever it pulls ingredients, it does so across all versions, so
	//if you go to save a recipe and now you have duplicate ingredients across two different versions, it shows those
	//duplicates. Pretty sure it's just because I didn't handle the versioning stuff right so once that's taken care of,
	//that shouldn't happen anymore.

	pageData := RecipePageData{
		PageData: PageData{
			UserID:          sessionUserID,
			PresetTagGroups: services.PresetTagGroups,
		},

		CreatorID:       recipeCreatorID,
		Added:           added,
		Bookmarked:      bookmarked,
		PrimaryName:     data.Recipe.PrimaryName,
		VariantName:     data.Recipe.VariantName,
		Description:     data.Recipe.Description,
		ImageURL:        data.Recipe.ImageURL,
		Ingredients:     data.Ingredients,
		Steps:           data.Steps,
		StepIngredients: data.StepIngredients,
		CreatorUsername: creatorusername,
		Servings:        data.Recipe.Servings,
		PrepTimeMinutes: data.Recipe.PrepTimeMinutes,
		Tags:            data.Recipe.Tags,
	}

	var buf bytes.Buffer
	err = a.Templates["recipe.html"].ExecuteTemplate(&buf, "index", pageData)
	if err != nil {
		log.Printf("Error rendering recipe template: %v", err)
		http.Error(w, "Template error", http.StatusInternalServerError)
		return
	}
	w.Write(buf.Bytes())
}

func (a *App) handlePrintMode(w http.ResponseWriter, r *http.Request) {
	sessionUserID, loggedIn := a.getUserIDFromSession(r)
	if loggedIn {
		_, err := a.Users.GetUsernameByID(sessionUserID)
		if err != nil {
			http.Error(w, "Invalid session", http.StatusInternalServerError)
			return
		}
	}

	primaryName := r.URL.Query().Get("primary_name")
	variantName := r.URL.Query().Get("variant_name")
	creatorID := r.URL.Query().Get("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	data, recipeCreatorID, err := a.Recipes.GetRecipeForView(primaryName, variantName, creatorID)
	if err != nil {
		http.Error(w, "Recipe not found", http.StatusNotFound)
		return
	}

	creatorusername, err := a.Users.GetUsernameByID(recipeCreatorID)
	if err != nil {
		creatorusername = "Unknown"
	}

	pageData := RecipePageData{
		PageData: PageData{
			UserID:          sessionUserID,
			PresetTagGroups: services.PresetTagGroups,
		},

		CreatorID:       recipeCreatorID,
		PrimaryName:     data.Recipe.PrimaryName,
		VariantName:     data.Recipe.VariantName,
		Description:     data.Recipe.Description,
		ImageURL:        data.Recipe.ImageURL,
		Ingredients:     data.Ingredients,
		Steps:           data.Steps,
		StepIngredients: data.StepIngredients,
		CreatorUsername: creatorusername,
		Servings:        data.Recipe.Servings,
		PrepTimeMinutes: data.Recipe.PrepTimeMinutes,
		Tags:            data.Recipe.Tags,
	}

	var buf bytes.Buffer
	err = a.Templates["printing_mode.html"].ExecuteTemplate(&buf, "printing_mode.html", pageData)
	if err != nil {
		log.Printf("Error rendering printing mode template: %v", err)
		http.Error(w, "Template error", http.StatusInternalServerError)
		return
	}
	w.Write(buf.Bytes())
}

func generateToken() (string, error) { // email/reset tokens
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func buildVerificationEmail(username, verificationURL string) (string, error) {
	tmpl, err := template.ParseFiles("templates/Email_Templates/verifyEmail.html")
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, struct {
		Username        string
		VerificationURL string
	}{
		Username:        username,
		VerificationURL: verificationURL,
	}); err != nil {
		return "", err
	}

	return buf.String(), nil
}

func buildPasswordResetEmail(resetURL string) (string, error) {
	tmpl, err := template.ParseFiles("templates/Email_Templates/resetEmail.html")
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, struct {
		ResetURL string
	}{
		ResetURL: resetURL,
	}); err != nil {
		return "", err
	}

	return buf.String(), nil
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// Old email link function just returns text and url
// func emailLink(url, text string) string {
// 	return text + " " + url
// }

// TODO: I've been able to translate everything to our new backend pretty well thus far, but I'm way out of my depth with
// the shopping list feature. Definitely need one of you who knows how it all works much better than I do to help
// me out lmao
func (a *App) handleShoppingList(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
		return
	}

	username, err := a.Users.GetUsernameByID(userID)
	if err != nil {
		log.Printf("Error getting username for user ID %s: %v", userID, err)
		http.Error(w, "could not load user info", http.StatusInternalServerError)
		return
	}

	needOnly := r.URL.Query().Get("need_only") == "1"

	items, err := a.Shopping.GetItems(userID)
	if err != nil {
		log.Printf("Error getting shopping list for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	recipes, err := a.Shopping.GetRecipes(userID)
	if err != nil {
		log.Printf("Error getting shopping list recipes for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	outdated, err := a.Shopping.OutdatedRecipes(userID, a.Recipes)
	if err != nil {
		log.Printf("Error checking shopping list recipes for changes for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	data := shoppingListData(items, recipes, needOnly)
	data["Username"] = username
	data["Outdated"] = outdated
	data["UserID"] = userID
	err = a.Templates["shoppingList.html"].ExecuteTemplate(w, "index", data)
	if err != nil {
		log.Printf("Error rendering shopping list template: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func (a *App) handleShoppingListAdd(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		w.Header().Set("HX-Redirect", "/users/v1/login")
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "could not parse form", http.StatusBadRequest)
		return
	}

	primaryName := r.URL.Query().Get("primary_name")
	variantName := r.URL.Query().Get("variant_name")
	creatorID := r.URL.Query().Get("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	versionID, err := a.Recipes.GetLatestVersionID(a.Recipes.DB, primaryName, variantName, creatorID)
	if err != nil {
		http.Error(w, "recipe not found", http.StatusNotFound)
		return
	}

	ingredients, err := a.Recipes.GetIngredients(a.Recipes.DB, primaryName, variantName, creatorID)
	if err != nil {
		log.Printf("Error loading ingredients for recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if err := a.Shopping.AddRecipeIngredients(userID, versionID, ingredients); err != nil {
		log.Printf("Error adding recipe %s - %s by %s to shopping list for user ID %s: %v", primaryName, variantName, creatorID, userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// The shopping list page updates a recipe to its newest ingredients and redraws the whole section.
	if r.URL.Query().Get("render") == "section" {
		a.renderShoppingListSection(w, userID, needOnlyFrom(r))
		return
	}

	// Swap the button for a version of itself that confirms the add.
	if err := a.Templates["recipe.html"].ExecuteTemplate(w, "shopping-btn", map[string]any{
		"PrimaryName": primaryName,
		"VariantName": variantName,
		"CreatorID":   creatorID,
		"Added":       true,
	}); err != nil {
		log.Printf("Error rendering shopping button: %v", err)
	}
}

// handleShoppingListRemoveRecipe takes a whole recipe back off the list, along
// with every ingredient it put there.
func (a *App) handleShoppingListRemoveRecipe(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		w.Header().Set("HX-Redirect", "/users/v1/login")
		return
	}

	recipeID, err := strconv.ParseInt(r.URL.Query().Get("recipe_id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid recipe id", http.StatusBadRequest)
		return
	}

	if err := a.Shopping.RemoveRecipe(userID, recipeID); err != nil {
		log.Printf("Error removing recipe %d from shopping list for user ID %s: %v", recipeID, userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// The recipe page toggles a single button, the shopping list page redraws the
	// whole section it just deleted a recipe from.
	if r.URL.Query().Get("render") == "button" {
		if err := a.Templates["recipe.html"].ExecuteTemplate(w, "shopping-btn", map[string]any{
			"RecipeID": recipeID,
			"Added":    false,
		}); err != nil {
			log.Printf("Error rendering shopping button: %v", err)
		}
		return
	}

	a.renderShoppingListSection(w, userID, needOnlyFrom(r))
}

func (a *App) handleShoppingListCheck(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		w.Header().Set("HX-Redirect", "/users/v1/login")
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "could not parse form", http.StatusBadRequest)
		return
	}

	name := r.URL.Query().Get("name")
	unit := r.URL.Query().Get("unit")
	checked := r.FormValue("checked") != ""

	if err := a.Shopping.SetChecked(userID, name, unit, checked); err != nil {
		log.Printf("Error checking shopping list item for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	a.renderShoppingListSection(w, userID, needOnlyFrom(r))
}

// handleShoppingListCheckAll ticks off, or clears, every line at once.
func (a *App) handleShoppingListCheckAll(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		w.Header().Set("HX-Redirect", "/users/v1/login")
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "could not parse form", http.StatusBadRequest)
		return
	}

	if err := a.Shopping.SetAllChecked(userID, r.FormValue("checked") != ""); err != nil {
		log.Printf("Error checking all shopping list items for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	a.renderShoppingListSection(w, userID, needOnlyFrom(r))
}

// handleShoppingListQty saves how much of the shopper bought and in what unit, ready for when it goes into the pantry.
func (a *App) handleShoppingListQty(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		w.Header().Set("HX-Redirect", "/users/v1/login")
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "could not parse form", http.StatusBadRequest)
		return
	}

	name := r.URL.Query().Get("name")
	unit := r.URL.Query().Get("unit")

	if err := a.Shopping.SetBought(userID, name, unit, r.FormValue("qty"), r.FormValue("qty_unit")); err != nil {
		if errors.Is(err, services.ErrInvalidQuantity) {
			http.Error(w, "invalid quantity", http.StatusBadRequest)
			return
		}
		log.Printf("Error setting shopping list quantity for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleShoppingListToPantry(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		w.Header().Set("HX-Redirect", "/users/v1/login")
		return
	}

	if _, err := a.Shopping.AddCheckedToPantry(userID, a.Pantry); err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	a.renderShoppingListSection(w, userID, needOnlyFrom(r))
}

// handleShoppingListFilter: redraws the list with or without the lines the pantry already covers.
func (a *App) handleShoppingListFilter(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		w.Header().Set("HX-Redirect", "/users/v1/login")
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "could not parse form", http.StatusBadRequest)
		return
	}

	a.renderShoppingListSection(w, userID, r.FormValue("need_only") != "")
}

func needOnlyFrom(r *http.Request) bool {
	return r.URL.Query().Get("need_only") == "1"
}

// only what I need to buy filter
func shoppingListRows(items []services.ShoppingListItemV1, needOnly bool) []services.ShoppingListItemV1 {
	if !needOnly {
		return items
	}
	var kept []services.ShoppingListItemV1
	for _, item := range items {
		if item.NeedsBuying() {
			kept = append(kept, item)
		}
	}
	return kept
}

func shoppingListData(items []services.ShoppingListItemV1, recipes []services.ShoppingListRecipe, needOnly bool) map[string]any {
	shown := shoppingListRows(items, needOnly)

	allChecked := len(items) > 0
	anyChecked := false
	remaining := 0
	for _, item := range items {
		if !item.Checked {
			allChecked = false
			remaining++
			continue
		}
		anyChecked = true
	}

	return map[string]any{
		"Items":      shown,
		"Recipes":    recipes,
		"NeedOnly":   needOnly,
		"AllChecked": allChecked,
		"AnyChecked": anyChecked,
		"Total":      len(items),
		"Remaining":  remaining,
		"Hidden":     len(items) - len(shown),
	}
}

func (a *App) renderShoppingListSection(w http.ResponseWriter, userID string, needOnly bool) {
	items, err := a.Shopping.GetItems(userID)
	if err != nil {
		log.Printf("Error getting shopping list for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	recipes, err := a.Shopping.GetRecipes(userID)
	if err != nil {
		log.Printf("Error getting shopping list recipes for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	outdated, err := a.Shopping.OutdatedRecipes(userID, a.Recipes)
	if err != nil {
		log.Printf("Error checking shopping list recipes for changes for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	data := shoppingListData(items, recipes, needOnly)
	data["Outdated"] = outdated
	if err := a.Templates["shoppingList.html"].ExecuteTemplate(w, "shopping-list-section", data); err != nil {
		log.Printf("Error rendering shopping list section: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func (a *App) handlePantry(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
		return
	}

	username, err := a.Users.GetUsernameByID(userID)
	if err != nil {
		log.Printf("Error getting username for user ID %s: %v", userID, err)
		http.Error(w, "could not load user info", http.StatusInternalServerError)
		return
	}

	items, err := a.Pantry.GetPantryItems(userID)
	if err != nil {
		log.Printf("Error getting pantry items for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	err = a.Templates["pantry.html"].ExecuteTemplate(w, "index", map[string]any{
		"UserID":   userID,
		"Username": username,
		"Items":    items,
	})
	if err != nil {
		log.Printf("Error rendering pantry template: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func (a *App) handlePantryAdd(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "could not parse form", http.StatusBadRequest)
		return
	}

	name := strings.TrimSpace(r.FormValue("name"))

	if name != "" {
		if err := a.Pantry.AddPantryItem(userID, name, r.FormValue("quantity"), r.FormValue("unit")); err != nil {
			if errors.Is(err, services.ErrInvalidQuantity) {
				a.renderPantrySection(w, userID, "Enter a quantity like 2, 1/2 or 1 1/2.")
				return
			}
			log.Printf("Error adding pantry item for user ID %s: %v", userID, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	}

	a.renderPantrySection(w, userID, "")
}

func (a *App) handlePantryRemove(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
		return
	}

	if err := a.Pantry.RemovePantryItem(userID, r.URL.Query().Get("name"), r.URL.Query().Get("unit")); err != nil {
		log.Printf("Error removing pantry item for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	a.renderPantrySection(w, userID, "")
}

func (a *App) renderPantrySection(w http.ResponseWriter, userID string, errMsg string) {
	items, err := a.Pantry.GetPantryItems(userID)
	if err != nil {
		log.Printf("Error getting pantry items for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if err := a.Templates["pantry.html"].ExecuteTemplate(w, "pantry-section", map[string]any{
		"Items": items,
		"Error": errMsg,
	}); err != nil {
		log.Printf("Error rendering pantry section: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func (a *App) handleDeleteRecipe(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)

	if !ok {
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
		return
	}

	primaryName := r.URL.Query().Get("primary_name")
	variantName := r.URL.Query().Get("variant_name")
	creatorID := r.URL.Query().Get("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	data, ownerID, err := a.Recipes.GetRecipeForView(primaryName, variantName, creatorID)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	if ownerID != userID {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}

	if err := a.Recipes.DeleteRecipe(primaryName, variantName, creatorID); err != nil {
		log.Printf("Error deleting recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	if data.Recipe.ImageURL != "" {
		if err := a.Images.Store.Delete(data.Recipe.ImageURL); err != nil {
			log.Printf("Error deleting image of recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
		}
	}

	http.Redirect(w, r, "/recipes/v1/myRecipe", http.StatusSeeOther)
}

func (a *App) handleEditRecipe(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)

	if !ok {
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
		return
	}

	primaryName := r.URL.Query().Get("primary_name")
	variantName := r.URL.Query().Get("variant_name")
	creatorID := r.URL.Query().Get("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	data, ownerID, err := a.Recipes.GetRecipeForView(primaryName, variantName, creatorID)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	if ownerID != userID {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	username, err := a.Users.GetUsernameByID(userID)
	if err != nil {
		http.Error(w, "Invalid session", http.StatusInternalServerError)
		return
	}

	versions, err := a.Recipes.GetVersions(primaryName, variantName, creatorID)
	if err != nil {
		log.Printf("Error loading versions for recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	pageData := RecipePageData{
		PageData: PageData{
			UserID:          userID,
			PresetTagGroups: services.PresetTagGroups,
		},
		CreatorUsername: username,
		PrimaryName:     primaryName,
		VariantName:     variantName,
		CreatorID:       creatorID,
		Description:     data.Recipe.Description,
		ImageURL:        data.Recipe.ImageURL,
		Ingredients:     data.Ingredients,
		Steps:           data.Steps,
		Servings:        data.Recipe.Servings,
		PrepTimeMinutes: data.Recipe.PrepTimeMinutes,
		Tags:            data.Recipe.Tags,
		Versions:        versions,
	}

	if restore := r.URL.Query().Get("restore"); restore != "" {
		versionID, err := strconv.ParseInt(restore, 10, 64)
		if err != nil || versionID < 1 {
			http.Error(w, "Invalid version", http.StatusBadRequest)
			return
		}

		version, err := a.Recipes.GetVersion(userID, primaryName, variantName, creatorID, versionID)
		if errors.Is(err, services.ErrRecipeNotFound) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			log.Printf("Error loading version %d of recipe %s - %s by %s: %v", versionID, primaryName, variantName, creatorID, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		pageData.Ingredients, err = a.Recipes.GetIngredients(a.Recipes.DB, primaryName, variantName, creatorID)
		if err != nil {
			log.Printf("Error loading ingredients for version %d: %v", versionID, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		pageData.Steps, err = a.Recipes.GetSteps(a.Recipes.DB, primaryName, variantName, creatorID)
		if err != nil {
			log.Printf("Error loading steps for version %d: %v", versionID, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		pageData.RestoredVersion = version.VersionNumber
	}

	buf := new(bytes.Buffer)

	err = a.Templates["edit_recipe.html"].ExecuteTemplate(buf, "index", pageData)
	if err != nil {
		log.Printf("Error rendering edit recipe template: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Cache-Control", "no-store") // instruct the browswer not to cache the response
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, err = buf.WriteTo(w)
	if err != nil {
		log.Printf("Error writing edit recipe response: %v", err)
	}
}

func (a *App) handleRecipeVersion(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	primaryName := r.URL.Query().Get("primary_name")
	variantName := r.URL.Query().Get("variant_name")
	creatorID := r.URL.Query().Get("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	versionID, err := strconv.ParseInt(r.URL.Query().Get("version_id"), 10, 64)
	if err != nil || versionID < 1 {
		http.Error(w, "Invalid version", http.StatusBadRequest)
		return
	}

	version, err := a.Recipes.GetVersion(userID, primaryName, variantName, creatorID, versionID)
	if errors.Is(err, services.ErrRecipeNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		log.Printf("Error loading version %d of recipe %s - %s by %s: %v", versionID, primaryName, variantName, creatorID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	currentVersionID, err := a.Recipes.GetLatestVersionID(a.Recipes.DB, primaryName, variantName, creatorID)
	if err != nil {
		log.Printf("Error loading current version of recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	ingredients, err := a.Recipes.GetIngredients(a.Recipes.DB, primaryName, variantName, creatorID)
	if err != nil {
		log.Printf("Error loading ingredients for version %d: %v", versionID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	steps, err := a.Recipes.GetSteps(a.Recipes.DB, primaryName, variantName, creatorID)
	if err != nil {
		log.Printf("Error loading steps for version %d: %v", versionID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	err = a.Templates["edit_recipe.html"].ExecuteTemplate(w, "version-preview", map[string]any{
		"PrimaryName":   primaryName,
		"VariantName":   variantName,
		"CreatorID":     creatorID,
		"VersionID":     versionID,
		"VersionNumber": version.VersionNumber,
		"IsCurrent":     versionID == currentVersionID,
		"Ingredients":   ingredients,
		"Steps":         steps,
	})
	if err != nil {
		log.Printf("Error rendering version preview: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

// TODO: Saving a new recipe needs to create a new version, which my current changes don't really do. Silvia?
// And once that's fixed, the save function obviously needs to be tested since there's probably something stupid
// I missed here.
func (a *App) handleSaveRecipe(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)

	if !ok {
		http.Redirect(w, r, "/users/v1/login", http.StatusSeeOther)
		return
	}

	primaryName := r.URL.Query().Get("primary_name")
	variantName := r.URL.Query().Get("variant_name")
	creatorID := r.URL.Query().Get("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}

	formPrimaryName := strings.TrimSpace(r.PostFormValue("primary_name"))
	if formPrimaryName == "" {
		http.Error(w, "Recipe primary name cannot be empty", http.StatusBadRequest)
		return
	}

	if len([]rune(formPrimaryName)) > 200 {
		http.Error(w, "Recipe primary name cannot exceed 200 characters", http.StatusBadRequest)
		return
	}

	formVariantName := strings.TrimSpace(r.PostFormValue("variant_name"))
	if formVariantName == "" {
		http.Error(w, "Recipe variant name cannot be empty", http.StatusBadRequest)
		return
	}

	if len([]rune(formVariantName)) > 200 {
		http.Error(w, "Recipe variant name cannot exceed 200 characters", http.StatusBadRequest)
		return
	}

	formDescription := strings.TrimSpace(r.PostFormValue("description"))
	if len([]rune(formDescription)) > 2000 {
		http.Error(w, "Recipe description cannot exceed 2000 characters", http.StatusBadRequest)
		return
	}

	tags := r.PostForm["tags"]

	servings, err := strconv.Atoi(r.PostFormValue("servings"))
	if err != nil || servings <= 0 {
		http.Error(w, "Servings must be a positive number", http.StatusBadRequest)
		return
	}

	prepTime, err := strconv.Atoi(r.PostFormValue("prep_time_minutes"))
	if err != nil || prepTime < 0 {
		http.Error(w, "Invalid preparation time", http.StatusBadRequest)
		return
	}

	names := r.PostForm["ingredient_name"]
	amounts := r.PostForm["ingredient_qty"]
	units := r.PostForm["ingredient_unit"]

	var ingredients []services.IngredientV1
	for i, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		ingredient := services.IngredientV1{Name: name}
		if i < len(amounts) {
			ingredient.Amount = strings.TrimSpace(amounts[i])
		}
		if i < len(units) {
			ingredient.Unit = units[i]
		}
		ingredients = append(ingredients, ingredient)
	}

	instructions := r.PostForm["step_instruction"]
	stepIngredients := r.PostForm["step_ingredients"]

	var steps []services.RecipeStepV1
	for i, instruction := range instructions {
		instruction = strings.TrimSpace(strings.ReplaceAll(instruction, "\r\n", "\n"))
		if instruction == "" {
			continue
		}
		// step := services.RecipeStepV1{StepNumber: len(steps) + 1, Instruction: instruction}
		// if i < len(notes) {
		// 	step.Notes = strings.TrimSpace(notes[i])
		// }
		if i < len(stepIngredients) {
			raw := strings.ReplaceAll(strings.Trim(stepIngredients[i], "[] "), "  ", ",")
			for _, name := range strings.Split(raw, ",") {
				if name = strings.TrimSpace(name); name != "" {
					// step.StepIngredients = append(step.StepIngredients, services.StepIngredientV1{Ingredient: name})
				}
			}
		}
		// steps = append(steps, step)
	}

	var imageURL string
	var oldImageURL string

	file, header, err := r.FormFile("myfile")

	if err == nil {
		defer func() {
			if err := file.Close(); err != nil {
				log.Println("Error closing file;", err)
			}
		}()
		imageURL, err = a.Images.Process(file, header)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if old, _, err := a.Recipes.GetRecipeForView(primaryName, variantName, creatorID); err == nil {
			oldImageURL = old.Recipe.ImageURL
		}
	}

	data := services.RecipeUpdateV1{
		PrimaryName:     formPrimaryName,
		VariantName:     formVariantName,
		ImageURL:        imageURL,
		Description:     formDescription,
		Tags:            tags,
		Servings:        servings,
		PrepTimeMinutes: prepTime,
		Ingredients:     ingredients,
		Steps:           steps,
	}

	if err := a.Recipes.UpdateRecipe(userID, primaryName, variantName, creatorID, data); err != nil {
		if errors.Is(err, services.ErrRecipeNotFound) {
			http.NotFound(w, r)
			return
		}

		log.Printf("Failed to update recipe: %v", err)
		http.Error(w, "Unable to update recipe", http.StatusInternalServerError)
		return
	}

	if oldImageURL != "" {
		if err := a.Images.Store.Delete(oldImageURL); err != nil {
			log.Printf("Error deleting old image of recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
		}
	}

	redirectURL := fmt.Sprintf("/recipes/v1?primary=%s&variant=%s&creator=%s",
		url.QueryEscape(primaryName),
		url.QueryEscape(variantName),
		url.QueryEscape(creatorID))
	http.Redirect(w, r, redirectURL, http.StatusSeeOther)
}

func (a *App) handleImagePreview(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.getUserIDFromSession(r); !ok {
		http.Error(w, "not logged in", http.StatusUnauthorized)
		return
	}

	file, header, err := r.FormFile("myfile")
	if err != nil {
		http.Error(w, "No image chosen", http.StatusBadRequest)
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			log.Println("Error closing file:", err)
		}
	}()

	showError := func(msg string) {
		w.Header().Set("HX-Retarget", "#image-field")
		w.Header().Set("HX-Reswap", "outerHTML")
		if err := a.Templates["edit_recipe.html"].ExecuteTemplate(w, "image-field", msg); err != nil {
			log.Printf("Error rendering image field: %v", err)
		}
	}

	if err := a.Images.ValidateSize(header.Size); err != nil {
		showError(err.Error())
		return
	}

	mimeType, err := a.Images.DetectType(file)
	if err == nil {
		err = a.Images.ValidateType(mimeType)
	}
	if err != nil {
		showError("Only JPEG and PNG images are allowed")
		return
	}

	if _, err := file.Seek(0, 0); err != nil {
		http.Error(w, "Could not read image", http.StatusInternalServerError)
		return
	}

	data, err := io.ReadAll(file)
	if err != nil {
		http.Error(w, "Could not read image", http.StatusInternalServerError)
		return
	}

	src := template.URL("data:" + mimeType + ";base64," + base64.StdEncoding.EncodeToString(data))
	if err := a.Templates["edit_recipe.html"].ExecuteTemplate(w, "sidebar-image", src); err != nil {
		log.Printf("Error rendering sidebar image: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if _, err := w.Write([]byte(`<p id="image-error" hx-swap-oob="innerHTML"></p>`)); err != nil {
		log.Printf("Error writing image error reset: %v", err)
	}
}

func (a *App) handleCookBook(w http.ResponseWriter, r *http.Request) {
	username := ""
	var userID string

	if uid, ok := a.getUserIDFromSession(r); ok {
		userID = uid
		u, err := a.Users.GetUsernameByID(uid)
		if err != nil {
			http.Error(w, "Invalid session", http.StatusInternalServerError)
			return
		}
		username = u
	}

	recipes, err := a.Recipes.GetCookBookRecipes(userID)
	if err != nil {
		log.Printf("Error retrieving cookbook for user ID %s: %v", userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	data := map[string]any{
		"Query":    "",
		"UserID":   userID,
		"Username": username,
		"Recipes":  recipes,
	}

	if err := a.Templates["cookBook.html"].ExecuteTemplate(w, "index", data); err != nil {
		log.Printf("Error rendering cookbook: %v", err)
	}

}

func (a *App) handleCookBookAdd(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		w.Header().Set("HX-Redirect", "/users/v1/login")
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "could not parse form", http.StatusBadRequest)
		return
	}

	primaryName := r.FormValue("primary_name")
	variantName := r.FormValue("variant_name")
	creatorID := r.FormValue("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	if err := a.CookBook.AddRecipeToCookBook(userID, primaryName, variantName, creatorID); err != nil {
		log.Printf("Error adding recipe %s - %s by %s to cookbook for user ID %s: %v", primaryName, variantName, creatorID, userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if err := a.Templates["recipe.html"].ExecuteTemplate(w, "cookbook-btn", map[string]any{
		"PrimaryName": primaryName,
		"VariantName": variantName,
		"CreatorID":   creatorID,
		"Bookmarked":  true,
	}); err != nil {
		log.Printf("Error rendering cookbook button: %v", err)
	}
}

func (a *App) handleCookBookRemove(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.getUserIDFromSession(r)
	if !ok {
		w.Header().Set("HX-Redirect", "/users/v1/login")
		return
	}

	primaryName := r.URL.Query().Get("primary_name")
	variantName := r.URL.Query().Get("variant_name")
	creatorID := r.URL.Query().Get("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	if err := a.CookBook.RemoveRecipeFromCookBook(userID, primaryName, variantName, creatorID); err != nil {
		log.Printf("Error removing recipe %s - %s by %s from cookbook for user ID %s: %v", primaryName, variantName, creatorID, userID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if err := a.Templates["recipe.html"].ExecuteTemplate(w, "cookbook-btn", map[string]any{
		"PrimaryName": primaryName,
		"VariantName": variantName,
		"CreatorID":   creatorID,
		"Bookmarked":  false,
	}); err != nil {
		log.Printf("Error rendering cookbook button: %v", err)
	}
}

func (a *App) handleCookingMode(w http.ResponseWriter, r *http.Request) {
	sessionUserID, loggedIn := a.getUserIDFromSession(r)
	if loggedIn {
		_, err := a.Users.GetUsernameByID(sessionUserID)
		if err != nil {
			http.Error(w, "Invalid session", http.StatusInternalServerError)
			return
		}
	}
	primaryName := r.URL.Query().Get("primary_name")
	variantName := r.URL.Query().Get("variant_name")
	creatorID := r.URL.Query().Get("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	data, recipeOwnerID, err := a.Recipes.GetRecipeForView(primaryName, variantName, creatorID)
	if err != nil {
		http.Error(w, "Recipe not found", http.StatusNotFound)
		return
	}

	added := false
	bookmarked := false
	if loggedIn {
		added, err = a.Shopping.HasRecipe(sessionUserID, primaryName, variantName, creatorID)
		if err != nil {
			log.Printf("Error checking shopping list for recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		bookmarked, err = a.CookBook.HasRecipe(sessionUserID, primaryName, variantName, creatorID)
		if err != nil {
			log.Printf("Error checking cookbook for recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	}

	creatorusername, err := a.Users.GetUsernameByID(recipeOwnerID)
	if err != nil {
		creatorusername = "Unknown"
	}

	pageData := RecipePageData{
		PageData: PageData{
			UserID:          sessionUserID,
			PresetTagGroups: services.PresetTagGroups,
		},

		PrimaryName:     primaryName,
		VariantName:     variantName,
		CreatorID:       creatorID,
		Added:           added,
		Bookmarked:      bookmarked,
		Description:     data.Recipe.Description,
		ImageURL:        data.Recipe.ImageURL,
		Ingredients:     data.Ingredients,
		Steps:           data.Steps,
		StepIngredients: data.StepIngredients,
		CreatorUsername: creatorusername,
		Servings:        data.Recipe.Servings,
		PrepTimeMinutes: data.Recipe.PrepTimeMinutes,
		Tags:            data.Recipe.Tags,
	}

	var buf bytes.Buffer
	err = a.Templates["cooking_mode_recipe.html"].ExecuteTemplate(&buf, "index", pageData)
	if err != nil {
		log.Printf("Error rendering recipe template: %v", err)
		http.Error(w, "Template error", http.StatusInternalServerError)
		return
	}
	w.Write(buf.Bytes())

}

func (a *App) handleCookingModeSteps(w http.ResponseWriter, r *http.Request) {
	sessionUserID, loggedIn := a.getUserIDFromSession(r)

	if loggedIn {
		_, err := a.Users.GetUsernameByID(sessionUserID)
		if err != nil {
			http.Error(w, "Invalid session", http.StatusInternalServerError)
			return
		}
	}

	idStr := strings.TrimPrefix(r.URL.Path, "/cooking-mode/v1/")
	idStr = strings.TrimSuffix(idStr, "/steps")

	primaryName := r.URL.Query().Get("primary_name")
	variantName := r.URL.Query().Get("variant_name")
	creatorID := r.URL.Query().Get("creatorID")

	if primaryName == "" || variantName == "" || creatorID == "" {
		http.NotFound(w, r)
		return
	}

	data, recipeOwnerID, err := a.Recipes.GetRecipeForView(primaryName, variantName, creatorID)
	if err != nil {
		http.Error(w, "Recipe not found", http.StatusNotFound)
		return
	}

	totalSteps := len(data.Steps)
	if totalSteps == 0 {
		http.Error(w, "This recipe has no instructions yet", http.StatusNotFound)
		return
	}

	stepNumber := 1
	if rawStep := r.URL.Query().Get("step"); rawStep != "" {
		parsedStep, parseErr := strconv.Atoi(rawStep)
		if parseErr != nil || parsedStep < 1 || parsedStep > totalSteps {
			http.Error(w, "Invalid step number", http.StatusBadRequest)
			return
		}
		stepNumber = parsedStep
	}

	stepIndex := stepNumber - 1

	creatorUsername, err := a.Users.GetUsernameByID(recipeOwnerID)
	if err != nil {
		creatorUsername = "Unknown"
	}

	added := false
	bookmarked := false

	if loggedIn {
		added, err = a.Shopping.HasRecipe(sessionUserID, primaryName, variantName, creatorID)
		if err != nil {
			log.Printf("Error checking shopping list for recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		bookmarked, err = a.CookBook.HasRecipe(sessionUserID, primaryName, variantName, creatorID)
		if err != nil {
			log.Printf("Error checking cookbook for recipe %s - %s by %s: %v", primaryName, variantName, creatorID, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	}

	pageData := RecipePageData{
		PageData: PageData{
			UserID:          sessionUserID,
			PresetTagGroups: services.PresetTagGroups,
		},

		PrimaryName:     primaryName,
		VariantName:     variantName,
		CreatorID:       creatorID,
		Added:           added,
		Bookmarked:      bookmarked,
		Description:     data.Recipe.Description,
		ImageURL:        data.Recipe.ImageURL,
		Ingredients:     data.Ingredients,
		Steps:           data.Steps,
		StepIngredients: data.StepIngredients,
		CreatorUsername: creatorUsername,
		Servings:        data.Recipe.Servings,
		PrepTimeMinutes: data.Recipe.PrepTimeMinutes,
		Tags:            data.Recipe.Tags,

		StepIndex:    stepIndex,
		StepNumber:   stepNumber,
		TotalSteps:   totalSteps,
		PreviousStep: stepNumber - 1,
		NextStep:     stepNumber + 1,
		HasPrevious:  stepNumber > 1,
		HasNext:      stepNumber < totalSteps,
	}

	var buf bytes.Buffer
	err = a.Templates["cooking_mode_step-by-step.html"].ExecuteTemplate(&buf, "index", pageData)
	if err != nil {
		log.Printf("Error rendering cooking mode steps template: %v", err)
		http.Error(w, "Template error", http.StatusInternalServerError)
		return
	}

	w.Write(buf.Bytes())
}
