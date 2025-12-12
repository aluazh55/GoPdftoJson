package main

import (
	"bytes"
	"os"

	_ "pdfparser/docs" // <--- ВАЖНО: Измените "FinalPDFtoJson" на имя вашего модуля!

	httpSwagger "github.com/swaggo/http-swagger"

	// swaggerFiles "github.com/swaggo/files"
	// ginSwagger "github.com/swaggo/gin-swagger"

	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/ledongthuc/pdf"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"golang.org/x/crypto/bcrypt"
)

// SeqWrite реализует io.Writer для отправки логов в Seq.
type SeqWrite struct {
	URL string
}

// Write принимает байты лога от zerolog, форматирует их в CLEF-пакет
// и отправляет в Seq по HTTP.
func (w *SeqWrite) Write(p []byte) (n int, err error) {
	var logEvent map[string]interface{}
	if err := json.Unmarshal(p, &logEvent); err != nil {
		return len(p), nil
	}

	clefEvent := make(map[string]interface{})

	// --- Сообщение ---
	msg := "Log message missing"
	if m, ok := logEvent["message"]; ok {
		msg = fmt.Sprintf("%v", m)
		delete(logEvent, "message")
	}
	clefEvent["@m"] = msg
	clefEvent["MessageTemplate"] = msg

	// --- Уровень ---
	level := "Information"
	if lvl, ok := logEvent["level"].(string); ok {
		level = strings.Title(lvl)
		delete(logEvent, "level")
	}
	clefEvent["@l"] = level

	// --- Время ---
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	if t, ok := logEvent["time"]; ok {
		timestamp = fmt.Sprintf("%v", t)
		delete(logEvent, "time")
	}
	clefEvent["@t"] = timestamp
	clefEvent["Timestamp"] = timestamp

	// --- Остальные свойства ---
	for k, v := range logEvent {
		clefEvent[k] = v
	}

	// --- Формируем payload ---
	payload := map[string]interface{}{
		"Events": []map[string]interface{}{clefEvent},
	}

	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}

	// --- Отправка в Seq ---
	req, err := http.NewRequest("POST", w.URL, bytes.NewBuffer(jsonPayload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return 0, fmt.Errorf("Seq returned %d: %s", resp.StatusCode, string(body))
	}

	return len(p), nil
}

// Models
type User struct {
	ID           primitive.ObjectID `bson:"_id,omitempty"`
	Username     string             `bson:"username"`
	PasswordHash string             `bson:"password_hash"`
	CreatedAt    time.Time          `bson:"created_at"`
}

type Statement struct {
	ID                primitive.ObjectID `bson:"_id,omitempty"`
	UserID            primitive.ObjectID `bson:"user_id"`
	Bank              string             `bson:"bank"`
	Hash              string             `bson:"hash"`
	UploadDate        time.Time          `bson:"upload_date"`
	TotalTransactions int                `bson:"total_transactions"`
	RawTransactions   []interface{}      `bson:"raw_transactions"`
}

type Transaction struct {
	ID             primitive.ObjectID `bson:"_id,omitempty"`
	UserID         primitive.ObjectID `bson:"user_id"`
	StatementID    primitive.ObjectID `bson:"statement_id"`
	Bank           string             `bson:"bank"`
	Date           time.Time          `bson:"date"`
	DateProcessing *time.Time         `bson:"date_processing,omitempty"`
	Amount         float64            `bson:"amount"`
	Currency       string             `bson:"currency,omitempty"`
	Type           string             `bson:"type"`
	Description    string             `bson:"description"`
	UploadDate     time.Time          `bson:"upload_date"`
}

type KaspiTransaction struct {
	Date        string `json:"date"`
	Amount      string `json:"amount"`
	Transaction string `json:"transaction"`
	Details     string `json:"details"`
}

type HalykTransaction struct {
	DateOfTransaction      string `json:"date_of_transaction"`
	DateOfProcessing       string `json:"date_of_processing"`
	TransactionDescription string `json:"transaction_description"`
	TransactionAmount      string `json:"transaction_amount"`
	TransactionCurrency    string `json:"transaction_currency"`
}

// Global variables
var (
	client          *mongo.Client
	statementsCol   *mongo.Collection
	transactionsCol *mongo.Collection
	usersCol        *mongo.Collection
	templates       *template.Template
	sessions        = make(map[string]string) // sessionID -> userID
	seqLogger       zerolog.Logger
	seqURL          = "http://localhost:5341/api/events/raw" // Убедитесь, что это ваш адрес Seq
)

// @title Bank Statement Parser API
// @version 1.0
// @description Сервис для загрузки и парсинга PDF-выписок (Kaspi, Halyk) и анализа транзакций.
// @host localhost:5000
// @BasePath /
func main() {

	// Создаем наш writer, который отправляет HTTP-запрос
	seqWriter := &SeqWrite{URL: seqURL}

	// Создаем MultiLevelWriter, который пишет в консоль (os.Stdout) и в Seq
	multiWriter := zerolog.MultiLevelWriter(os.Stdout, seqWriter)

	// Инициализируем логгер
	seqLogger = zerolog.New(multiWriter).With().Timestamp().Logger()
	// Connect to MongoDB
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var err error
	client, err = mongo.Connect(ctx, options.Client().ApplyURI("mongodb://localhost:27017"))
	if err != nil {
		log.Fatal("MongoDB connection failed:", err)
	}
	defer client.Disconnect(ctx)

	// Test connection
	if err := client.Ping(ctx, nil); err != nil {
		log.Fatal("MongoDB ping failed:", err)
	}

	db := client.Database("bank_statements")
	statementsCol = db.Collection("statements")
	transactionsCol = db.Collection("transactions")
	usersCol = db.Collection("users")

	log.Println("✅ Successfully connected to MongoDB")
	seqLogger.Info().Msg("✅ Successfully connected to MongoDB")

	// Parse templates
	templates = template.Must(template.New("").Funcs(funcMap).ParseGlob("templates/*.html"))

	// Routes
	http.HandleFunc("/", landingHandler)
	http.HandleFunc("/register", registerHandler)
	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/logout", logoutHandler)
	http.HandleFunc("/dashboard", requireAuth(dashboardHandler))
	http.HandleFunc("/index", requireAuth(indexHandler))
	http.HandleFunc("/parse-pdf", requireAuth(parsePDFHandler))
	http.HandleFunc("/statements", requireAuth(statementsHandler))
	http.HandleFunc("/transactions", requireAuth(transactionsHandler))
	http.HandleFunc("/transaction/create", requireAuth(createTransactionHandler))
	http.HandleFunc("/transaction/update", requireAuth(updateTransactionHandler))
	http.HandleFunc("/transaction/delete", requireAuth(deleteTransactionHandler))
	http.HandleFunc("/transactionstwo", requireAuth(listTransactionsHandler)) // или /api/transactions

	// httpSwagger.Handler принимает URL к doc.json
	swaggerHandler := httpSwagger.Handler(
		httpSwagger.URL("http://localhost:5000/swagger/doc.json"),
	)

	// Используем http.HandleFunc, чтобы Swagger UI мог сам обработать все подпути (CSS, JS)
	http.HandleFunc("/swagger/", swaggerHandler)

	log.Println("🚀 Server starting on http://localhost:5000")
	log.Fatal(http.ListenAndServe(":5000", nil))
}

// Middleware
func requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session")
		if err != nil || sessions[cookie.Value] == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		next(w, r)
	}
}

func getCurrentUserID(r *http.Request) (primitive.ObjectID, error) {
	cookie, err := r.Cookie("session")
	if err != nil {
		return primitive.NilObjectID, err
	}
	userIDStr := sessions[cookie.Value]
	return primitive.ObjectIDFromHex(userIDStr)
}

// Handlers
func landingHandler(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session")
	if err == nil && sessions[cookie.Value] != "" {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	templates.ExecuteTemplate(w, "landing.html", nil)
}

func registerHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		templates.ExecuteTemplate(w, "register.html", nil)
		return
	}

	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	// Check if user exists
	ctx := context.Background()
	var existingUser User
	err := usersCol.FindOne(ctx, bson.M{"username": username}).Decode(&existingUser)
	if err == nil {
		templates.ExecuteTemplate(w, "register.html", map[string]string{
			"error": "Это имя уже занято",
		})
		return
	}

	// Hash password
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Create user
	user := User{
		Username:     username,
		PasswordHash: string(hash),
		CreatedAt:    time.Now().UTC(),
	}
	result, err := usersCol.InsertOne(ctx, user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Create session
	sessionID := primitive.NewObjectID().Hex()
	sessions[sessionID] = result.InsertedID.(primitive.ObjectID).Hex()

	http.SetCookie(w, &http.Cookie{
		Name:  "session",
		Value: sessionID,
		Path:  "/",
	})

	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		templates.ExecuteTemplate(w, "login.html", nil)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")

	ctx := context.Background()
	var user User
	err := usersCol.FindOne(ctx, bson.M{"username": username}).Decode(&user)
	if err != nil {
		templates.ExecuteTemplate(w, "login.html", map[string]string{
			"error": "Неверное имя или пароль",
		})
		return
	}

	// Check password
	err = bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password))
	if err != nil {
		templates.ExecuteTemplate(w, "login.html", map[string]string{
			"error": "Неверное имя или пароль",
		})
		return
	}

	// Create session
	sessionID := primitive.NewObjectID().Hex()
	sessions[sessionID] = user.ID.Hex()

	http.SetCookie(w, &http.Cookie{
		Name:  "session",
		Value: sessionID,
		Path:  "/",
	})

	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session")
	if err == nil {
		delete(sessions, cookie.Value)
	}

	http.SetCookie(w, &http.Cookie{
		Name:   "session",
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})

	http.Redirect(w, r, "/login", http.StatusFound)
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	userID, _ := getCurrentUserID(r)
	var user User
	usersCol.FindOne(context.Background(), bson.M{"_id": userID}).Decode(&user)

	templates.ExecuteTemplate(w, "index.html", map[string]interface{}{
		"current_user": map[string]string{"username": user.Username},
	})
}

func dashboardHandler(w http.ResponseWriter, r *http.Request) {
	userID, _ := getCurrentUserID(r)
	ctx := context.Background()

	// Get user
	var user User
	usersCol.FindOne(ctx, bson.M{"_id": userID}).Decode(&user)

	// Build query
	query := bson.M{"user_id": userID}

	// Bank filter
	if bank := r.URL.Query().Get("bank"); bank != "" {
		query["bank"] = bank
	}

	// Categories filter
	if cats := r.URL.Query().Get("categories"); cats != "" {
		categories := strings.Split(cats, ",")
		query["type"] = bson.M{"$in": categories}
	}

	// Date filter
	dateFilter := bson.M{}
	if fromYear := r.URL.Query().Get("from_year"); fromYear != "" {
		year, _ := strconv.Atoi(fromYear)
		month := 1
		day := 1
		if fromMonth := r.URL.Query().Get("from_month"); fromMonth != "" {
			month, _ = strconv.Atoi(fromMonth)
		}
		if fromDay := r.URL.Query().Get("from_day"); fromDay != "" {
			day, _ = strconv.Atoi(fromDay)
		}
		dateFilter["$gte"] = time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	}

	if toYear := r.URL.Query().Get("to_year"); toYear != "" {
		year, _ := strconv.Atoi(toYear)
		month := 12
		day := 31
		if toMonth := r.URL.Query().Get("to_month"); toMonth != "" {
			month, _ = strconv.Atoi(toMonth)
		}
		if toDay := r.URL.Query().Get("to_day"); toDay != "" {
			day, _ = strconv.Atoi(toDay)
		}
		dateFilter["$lte"] = time.Date(year, time.Month(month), day, 23, 59, 59, 0, time.UTC)
	}

	if len(dateFilter) > 0 {
		query["date"] = dateFilter
	}

	// Get transactions
	cursor, err := transactionsCol.Find(ctx, query, options.Find().SetSort(bson.D{{Key: "date", Value: -1}}).SetLimit(1000))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer cursor.Close(ctx)

	var transactions []Transaction
	cursor.All(ctx, &transactions)

	// Calculate stats
	var totalEarned, totalSpent, kaspiEarned, kaspiSpent, halykEarned, halykSpent float64
	for _, t := range transactions {
		if t.Amount > 0 {
			totalEarned += t.Amount
			if t.Bank == "kaspi" {
				kaspiEarned += t.Amount
			} else {
				halykEarned += t.Amount
			}
		} else {
			totalSpent += -t.Amount
			if t.Bank == "kaspi" {
				kaspiSpent += -t.Amount
			} else {
				halykSpent += -t.Amount
			}
		}
	}

	// Get distinct years
	distinctYears, _ := transactionsCol.Distinct(ctx, "date", bson.M{})
	yearsMap := make(map[int]bool)
	for _, d := range distinctYears {
		if t, ok := d.(primitive.DateTime); ok {
			yearsMap[t.Time().Year()] = true
		}
	}
	years := []int{}
	for y := range yearsMap {
		years = append(years, y)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(years)))

	data := map[string]interface{}{
		"current_user":        map[string]string{"username": user.Username},
		"transactions":        formatTransactions(transactions),
		"total_earned":        totalEarned,
		"total_spent":         totalSpent,
		"net_balance":         totalEarned - totalSpent,
		"kaspi_earned":        kaspiEarned,
		"kaspi_spent":         kaspiSpent,
		"halyk_earned":        halykEarned,
		"halyk_spent":         halykSpent,
		"bank_filter":         r.URL.Query().Get("bank"),
		"selected_categories": strings.Split(r.URL.Query().Get("categories"), ","),
		"categories":          []string{"Transfers", "Replenishment", "Purchases", "Expense", "Payment"},
		"years":               years,
		"months":              []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		"days":                []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31},
		"from_day":            r.URL.Query().Get("from_day"),
		"from_month":          r.URL.Query().Get("from_month"),
		"from_year":           r.URL.Query().Get("from_year"),
		"to_day":              r.URL.Query().Get("to_day"),
		"to_month":            r.URL.Query().Get("to_month"),
		"to_year":             r.URL.Query().Get("to_year"),
	}

	templates.ExecuteTemplate(w, "dashboard.html", data)
}

func formatTransactions(transactions []Transaction) []map[string]interface{} {
	result := []map[string]interface{}{}
	for _, t := range transactions {
		result = append(result, map[string]interface{}{
			"_id":         t.ID.Hex(),
			"date":        t.Date.Format("02.01.2006"),
			"bank":        t.Bank,
			"type":        t.Type,
			"description": t.Description,
			"amount":      t.Amount,
		})
	}
	return result
}

// Template helper functions
var funcMap = template.FuncMap{
	"printf": fmt.Sprintf,
	"contains": func(slice []string, item string) bool {
		for _, s := range slice {
			if s == item {
				return true
			}
		}
		return false
	},
	"capitalize": strings.Title,
}

// @Summary Загрузка и парсинг выписки PDF
// @Description Принимает PDF-файл выписки (Kaspi или Halyk), парсит его и сохраняет транзакции в MongoDB.
// @Tags files, parsing
// @Accept multipart/form-data
// @Produce json
// @Param file formData file true "PDF-файл банковской выписки"
// @Success 200 {object} map[string]interface{} "Успешный парсинг и сохранение"
// @Failure 400 {object} map[string]string "Ошибка: Не предоставлен файл или неверный тип файла"
// @Failure 405 {object} map[string]string "Ошибка: Метод не разрешен"
// @Router /parse-pdf [post]
func parsePDFHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	userID, _ := getCurrentUserID(r)

	// --> ВСТАВИТЬ СЮДА: Начало процесса
	seqLogger.Info().
		Str("UserID", userID.Hex()).
		Str("IP", r.RemoteAddr).
		Msg("Starting PDF parsing process")

	file, header, err := r.FormFile("file")
	if err != nil {
		// --> ВСТАВИТЬ СЮДА: Логирование ошибки (Нет файла)
		seqLogger.Error().
			Str("UserID", userID.Hex()).
			Err(err).
			Msg("Failed to read file from request") // Используйте эту строку

		json.NewEncoder(w).Encode(map[string]string{"error": "No file provided"})
		return
	}
	defer file.Close()

	if !strings.HasSuffix(strings.ToLower(header.Filename), ".pdf") {
		json.NewEncoder(w).Encode(map[string]string{"error": "File must be a PDF"})
		return
	}

	// Read PDF content
	content, err := io.ReadAll(file)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	text, err := extractTextFromPDF(content)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	// Detect bank and parse
	bankType := detectBankType(text)
	var transactions interface{}

	if bankType == "kaspi" {
		transactions = parseKaspiStatement(text)
	} else if bankType == "halyk" {
		transactions = parseHalykStatement(text)
	} else {
		json.NewEncoder(w).Encode(map[string]string{"error": "Unknown bank statement format"})
		return
	}

	// Save to MongoDB
	mongoResult := saveToMongoDB(userID, bankType, transactions)

	response := map[string]interface{}{
		"success":            true,
		"bank":               bankType,
		"total_transactions": len(transactions.([]interface{})),
		"transactions":       transactions,
	}

	if mongoResult["already_exists"] == true {
		response["message"] = "⚠️ This statement was already uploaded"
		response["already_exists"] = true
	} else {
		response["message"] = "✅ Statement saved to MongoDB"
		response["statement_id"] = mongoResult["statement_id"]
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func statementsHandler(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	cursor, _ := statementsCol.Find(ctx, bson.M{}, options.Find().SetSort(bson.D{{Key: "upload_date", Value: -1}}).SetLimit(50))

	var statements []map[string]interface{}
	cursor.All(ctx, &statements)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":    true,
		"total":      len(statements),
		"statements": statements,
	})
}

func transactionsHandler(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	query := bson.M{}

	if bank := r.URL.Query().Get("bank"); bank != "" {
		query["bank"] = bank
	}

	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		limit, _ = strconv.Atoi(l)
	}

	cursor, _ := transactionsCol.Find(ctx, query, options.Find().SetSort(bson.D{{Key: "date", Value: -1}}).SetLimit(int64(limit)))

	var transactions []Transaction
	cursor.All(ctx, &transactions)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":      true,
		"total":        len(transactions),
		"transactions": formatTransactions(transactions),
	})
}

// PDF Parsing Functions
func extractTextFromPDF(content []byte) (string, error) {
	reader, err := pdf.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return "", fmt.Errorf("pdf.NewReader: %w", err)
	}

	if reader == nil || reader.NumPage() == 0 {
		return "", fmt.Errorf("pdf has 0 pages or unreadable")
	}

	var sb strings.Builder
	for i := 1; i <= reader.NumPage(); i++ {
		page := reader.Page(i)
		if page.V.IsNull() {
			continue
		}
		pageText, err := page.GetPlainText(nil)
		if err != nil {
			// не фейлим весь разбор из-за одной страницы — логируем и продолжаем
			log.Printf("warning: GetPlainText page %d: %v", i, err)
			continue
		}
		sb.WriteString(pageText)
		sb.WriteString("\n")
	}

	text := sb.String()
	// Нормализация: убираем CR, NBSP и лишние пробелы
	text = strings.ReplaceAll(text, "\r", "")
	text = strings.ReplaceAll(text, "\u00A0", " ")

	return text, nil
}

func detectBankType(text string) string {
	if strings.Contains(text, "Kaspi Bank") || strings.Contains(text, "Kaspi Gold") {
		return "kaspi"
	}
	if strings.Contains(text, "Halyk") || strings.Contains(text, "HSBKKZKX") {
		return "halyk"
	}
	return "unknown"
}

func parseKaspiStatement(text string) []interface{} {
	transactions := []interface{}{}

	// 1. Сначала удаляем заголовки и служебные слова, которые могут мешать
	text = strings.ReplaceAll(text, "Date Amount Transaction Details", "")
	text = strings.ReplaceAll(text, "Date Amount Transaction", "")
	// Добавьте сюда другие служебные строки из выписки Kaspi, которые не являются транзакциями.

	// 2. Имитируем re.split в Python, находя все транзакции по их началу
	// Паттерн для поиска начала транзакции: ДД.ММ.ГГ, затем пробел, затем + или -
	splitPattern := regexp.MustCompile(`(\d{2}\.\d{2}\.\d{2}\s[\+\-])`)

	// Находим все совпадения (начала транзакций)
	matches := splitPattern.FindAllStringIndex(text, -1)

	if len(matches) == 0 {
		return transactions
	}

	// 3. Создаем список потенциальных блоков транзакций
	transactionBlocks := []string{}

	for i, match := range matches {
		start := match[0]
		end := len(text)
		if i < len(matches)-1 {
			end = matches[i+1][0]
		}
		transactionBlocks = append(transactionBlocks, text[start:end])
	}

	// 4. Парсим каждый блок
	// Более гибкий шаблон: не требует ^ в начале, использует \s* для гибкости.
	// (\d{2}\.\d{2}\.\d{2}) - Дата
	// ([\+\-]\s*[\d\s,]+,\d{2}) - Сумма
	// \s*₸?\s* - Опциональный символ тенге
	// (\w+) - Тип (Transfers, Payment)
	// (.+) - Детали
	transactionPattern := regexp.MustCompile(`(\d{2}\.\d{2}\.\d{2})\s+([\+\-]\s*[\d\s,]+,\d{2})\s*₸?\s+(\w+)\s+(.+)`)

	for _, block := range transactionBlocks {
		block = strings.TrimSpace(block)
		match := transactionPattern.FindStringSubmatch(block)

		if match != nil {
			// ... (Ваш код заполнения структуры KaspiTransaction)
			transactions = append(transactions, KaspiTransaction{
				Date:        match[1],
				Amount:      strings.ReplaceAll(match[2], " ", ""),
				Transaction: match[3],
				Details:     strings.TrimSpace(match[4]),
			})
		}
	}

	return transactions
}

func parseHalykStatement(text string) []interface{} {
	lines := strings.Split(text, "\n")
	transactions := []interface{}{}
	i := 0

	// 1. Паттерн для поиска одной даты
	singleDatePattern := regexp.MustCompile(`^\s*(\d{2}\.\d{2}\.\d{4})\s*$`)

	// 2. Паттерн для поиска суммы и валюты (устойчивый)
	amountPattern := regexp.MustCompile(`(-?[\d\s,]+\.\d{2}|-?[\d\s,]+,\d{2})\s*(KZT|USD|EUR)`)

	// Временные переменные для сбора полей транзакции
	var dateTran, dateProc, description string
	var amountStr, currency string

	// Флаг для игнорирования заголовков
	foundHeaders := false

	for i < len(lines) {
		line := strings.TrimSpace(lines[i])
		i++

		if line == "" {
			continue
		}

		// 0. Определяем, где начинаются транзакции (после строки Total:)
		if strings.Contains(strings.ToLower(line), "total:") {
			foundHeaders = true
			continue
		}

		if !foundHeaders {
			continue
		}

		// --- 1. Поиск даты транзакции (Date of transaction) ---
		dateMatch := singleDatePattern.FindStringSubmatch(line)
		if dateMatch != nil {
			dateTran = dateMatch[1]

			// --- 2. Поиск даты обработки (Date of processing) ---
			// Ищем следующую строку с датой
			dateProc = ""
			for j := i; j < len(lines); j++ {
				procLine := strings.TrimSpace(lines[j])
				procMatch := singleDatePattern.FindStringSubmatch(procLine)
				if procMatch != nil {
					dateProc = procMatch[1]
					i = j + 1 // Обновляем i, чтобы пропустить эту строку
					break
				}
			}

			// Если нашли обе даты, начинаем собирать описание и сумму
			if dateTran != "" && dateProc != "" {
				description = ""
				amountStr = ""
				currency = ""

				// --- 3. Сбор описания и суммы/валюты ---
				// Собираем строки, пока не найдем следующую дату (начало новой транзакции) или сумму/валюту

				tempText := ""
				k := i
				for k < len(lines) {
					currentLine := strings.TrimSpace(lines[k])
					k++

					// Если это новая дата (начало новой транзакции), останавливаем сбор
					if singleDatePattern.MatchString(currentLine) {
						k-- // Возвращаем k на одну позицию назад
						break
					}

					// Нормализуем строку (удаляем склеенные слова, где нет пробелов)
					// Этот шаг ОЧЕНЬ ВАЖЕН для текста, где все склеено
					currentLine = normalizeHalykLine(currentLine)

					// Ищем сумму и валюту
					amountMatches := amountPattern.FindStringSubmatch(currentLine)

					if amountMatches != nil {
						// Если нашли сумму, сохраняем ее и валюту.
						// Остаток строки (до суммы) идет в описание
						amountStr = amountMatches[1]
						currency = amountMatches[2]

						// Берем часть строки ДО суммы для описания
						amountIndex := amountPattern.FindStringIndex(currentLine)
						if amountIndex != nil {
							tempText += " " + currentLine[:amountIndex[0]]
						}

						// Мы нашли все, что нужно для этой транзакции
						i = k // Обновляем i, чтобы начать следующую итерацию с новой транзакции
						break
					} else {
						// Если это не сумма, считаем это частью описания
						tempText += " " + currentLine
					}
				}

				description = strings.TrimSpace(tempText)
				description = regexp.MustCompile(`\s+`).ReplaceAllString(description, " ") // Финальная нормализация пробелов

				// Если все поля собраны, сохраняем транзакцию
				if dateTran != "" && dateProc != "" && amountStr != "" {
					transactions = append(transactions, HalykTransaction{
						DateOfTransaction:      dateTran,
						DateOfProcessing:       dateProc,
						TransactionDescription: description,
						TransactionAmount:      amountStr,
						TransactionCurrency:    currency,
					})
				}
			}
		}
	}

	return transactions
}

// Вспомогательная функция для нормализации склеенных слов
func normalizeHalykLine(line string) string {
	// 1. Вставляем пробел перед KZT, USD, EUR (если склеены)
	line = regexp.MustCompile(`(\d)(KZT|USD|EUR)`).ReplaceAllString(line, "$1 $2")
	// 2. Вставляем пробел перед каждым словом, начинающимся с большой буквы, если оно приклеено к концу предыдущего слова
	// (Попытка разделить склеенные слова, например, "PURCHASEAlmaty" -> "PURCHASE Almaty")
	line = regexp.MustCompile(`([a-z])([A-Z])`).ReplaceAllString(line, "$1 $2")

	// 3. Заменяем склеенные двоеточия/запятые:
	line = strings.ReplaceAll(line, ":", ": ")

	return line
}

func normalizeAmount(amountStr string) float64 {
	s := strings.ReplaceAll(amountStr, " ", "")
	s = strings.ReplaceAll(s, "+", "")
	s = strings.ReplaceAll(s, ",", ".")
	s = regexp.MustCompile(`[^\d\.\-]`).ReplaceAllString(s, "")

	amount, _ := strconv.ParseFloat(s, 64)
	return amount
}

func generateStatementHash(transactions []interface{}) string {
	parts := []string{}

	for _, t := range transactions {
		var date, amount, desc string

		switch v := t.(type) {
		case KaspiTransaction:
			date = v.Date
			amount = v.Amount
			desc = v.Details
		case HalykTransaction:
			date = v.DateOfTransaction
			amount = v.TransactionAmount
			desc = v.TransactionDescription
		}

		if len(desc) > 100 {
			desc = desc[:100]
		}
		parts = append(parts, fmt.Sprintf("%s|%s|%s", date, amount, desc))
	}

	sort.Strings(parts)
	key := strings.Join(parts, "|")

	hash := sha256.Sum256([]byte(key))
	return hex.EncodeToString(hash[:])
}

func saveToMongoDB(userID primitive.ObjectID, bank string, transactions interface{}) map[string]interface{} {
	ctx := context.Background()

	transSlice := transactions.([]interface{})
	stmtHash := generateStatementHash(transSlice)

	// Check for duplicates
	var existing Statement
	err := statementsCol.FindOne(ctx, bson.M{"hash": stmtHash, "user_id": userID}).Decode(&existing)
	if err == nil {
		return map[string]interface{}{
			"already_exists": true,
			"statement_id":   existing.ID.Hex(),
		}
	}

	// Save statement
	statement := Statement{
		UserID:            userID,
		Bank:              bank,
		Hash:              stmtHash,
		UploadDate:        time.Now().UTC(),
		TotalTransactions: len(transSlice),
		RawTransactions:   transSlice,
	}

	result, _ := statementsCol.InsertOne(ctx, statement)
	statementID := result.InsertedID.(primitive.ObjectID)

	// Save transactions
	normTransactions := []interface{}{}

	for _, t := range transSlice {
		switch v := t.(type) {
		case KaspiTransaction:
			parts := strings.Split(v.Date, ".")
			year, _ := strconv.Atoi(parts[2])
			month, _ := strconv.Atoi(parts[1])
			day, _ := strconv.Atoi(parts[0])
			fullDate := time.Date(2000+year, time.Month(month), day, 0, 0, 0, 0, time.UTC)

			normTransactions = append(normTransactions, Transaction{
				UserID:      userID,
				StatementID: statementID,
				Bank:        "kaspi",
				Date:        fullDate,
				Amount:      normalizeAmount(v.Amount),
				Type:        v.Transaction,
				Description: v.Details,
				UploadDate:  time.Now().UTC(),
			})

		case HalykTransaction:
			transDate, _ := time.Parse("02.01.2006", v.DateOfTransaction)
			procDate, _ := time.Parse("02.01.2006", v.DateOfProcessing)
			amount := normalizeAmount(v.TransactionAmount)

			transType := determineHalykType(amount, v.TransactionDescription)

			normTransactions = append(normTransactions, Transaction{
				UserID:         userID,
				StatementID:    statementID,
				Bank:           "halyk",
				Date:           transDate,
				DateProcessing: &procDate,
				Amount:         amount,
				Currency:       v.TransactionCurrency,
				Type:           transType,
				Description:    v.TransactionDescription,
				UploadDate:     time.Now().UTC(),
			})
		}
	}

	if len(normTransactions) > 0 {
		transactionsCol.InsertMany(ctx, normTransactions)
	}

	return map[string]interface{}{
		"already_exists":     false,
		"statement_id":       statementID.Hex(),
		"transactions_saved": len(normTransactions),
		"message":            "Выписка успешно сохранена",
	}
}

// CREATE — добавление ручной транзакции
// @Summary Создать ручную транзакцию
// @Description Добавляет новую транзакцию вручную
// @Tags transactions
// @Accept multipart/form-data
// @Produce json
// @Param date        formData string true  "Дата (YYYY-MM-DD или DD.MM.YYYY)"
// @Param bank        formData string true  "kaspi | halyk | cash | other"
// @Param type        formData string true  "Replenishment | Expense | Payment | Transfers | Purchases"
// @Param description formData string false "Описание"
// @Param amount      formData number true  "Сумма (положительная — доход, отрицательная — расход)"
// @Security CookieAuth
// @Success 303 {string} string "Редирект на дашборд"
// @Failure 400 {object} map[string]string "Неверные данные"
// @Failure 405 {object} map[string]string "Метод не разрешён"
// @Failure 500 {object} map[string]string "Ошибка сервера"
// @Router /transaction/create [post]
func createTransactionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	userID, _ := getCurrentUserID(r)

	dateStr := r.FormValue("date")
	amountStr := r.FormValue("amount")
	bank := r.FormValue("bank")
	typ := r.FormValue("type")
	description := strings.TrimSpace(r.FormValue("description"))

	// Парсим дату (формат: 2025-12-12 или 12.12.2025)
	var date time.Time
	var err error
	if strings.Contains(dateStr, "-") {
		date, err = time.Parse("2006-01-02", dateStr)
	} else {
		date, err = time.Parse("02.01.2006", dateStr)
	}
	if err != nil {
		http.Error(w, "Неверный формат даты", http.StatusBadRequest)
		return
	}

	amount, err := strconv.ParseFloat(amountStr, 64)
	if err != nil {
		http.Error(w, "Неверная сумма", http.StatusBadRequest)
		return
	}

	transaction := Transaction{
		ID:          primitive.NewObjectID(),
		UserID:      userID,
		Bank:        bank,
		Date:        date,
		Amount:      amount,
		Type:        typ,
		Description: description,
		UploadDate:  time.Now().UTC(),
		// StatementID оставляем пустым — это ручная транзакция
	}

	_, err = transactionsCol.InsertOne(context.Background(), transaction)
	if err != nil {
		http.Error(w, "Ошибка сохранения", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

// @Summary Обновить транзакцию
// @Description Редактирование своей транзакции
// @Tags transactions
// @Accept multipart/form-data
// @Produce json
// @Param id          formData string true  "ID транзакции (24 hex символа)"
// @Param date        formData string true  "Новая дата"
// @Param bank        formData string true  "Новый банк"
// @Param type        formData string true  "Новый тип"
// @Param description formData string false "Новое описание"
// @Param amount      formData number true  "Новая сумма"
// @Security CookieAuth
// @Success 303 {string} string "Редирект"
// @Failure 400 {object} map[string]string
// @Failure 404 {object} map[string]string "Не найдено или нет доступа"
// @Failure 405 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /transaction/update [post]
func updateTransactionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	userID, _ := getCurrentUserID(r)
	idHex := r.FormValue("id")
	objID, err := primitive.ObjectIDFromHex(idHex)
	if err != nil {
		http.Error(w, "Неверный ID", http.StatusBadRequest)
		return
	}

	// Проверяем, что транзакция принадлежит пользователю
	var tx Transaction
	err = transactionsCol.FindOne(context.Background(), bson.M{"_id": objID, "user_id": userID}).Decode(&tx)
	if err != nil {
		http.Error(w, "Транзакция не найдена или доступ запрещён", http.StatusNotFound)
		return
	}

	// Обновляем поля
	dateStr := r.FormValue("date")
	amountStr := r.FormValue("amount")
	bank := r.FormValue("bank")
	typ := r.FormValue("type")
	description := strings.TrimSpace(r.FormValue("description"))

	var date time.Time
	if strings.Contains(dateStr, "-") {
		date, _ = time.Parse("2006-01-02", dateStr)
	} else {
		date, _ = time.Parse("02.01.2006", dateStr)
	}

	amount, _ := strconv.ParseFloat(amountStr, 64)

	update := bson.M{
		"$set": bson.M{
			"date":        date,
			"bank":        bank,
			"amount":      amount,
			"type":        typ,
			"description": description,
		},
	}

	_, err = transactionsCol.UpdateOne(context.Background(), bson.M{"_id": objID}, update)
	if err != nil {
		http.Error(w, "Ошибка обновления", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

// DELETE
// @Summary Удалить транзакцию
// @Description Удаляет только свою транзакцию
// @Tags transactions
// @Accept multipart/form-data
// @Produce json
// @Param id formData string true "ID транзакции (24 hex символа)"
// @Security CookieAuth
// @Success 303 {string} string "Редирект"
// @Failure 400 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 405 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /transaction/delete [post]
func deleteTransactionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	userID, _ := getCurrentUserID(r)
	idHex := r.FormValue("id")
	objID, err := primitive.ObjectIDFromHex(idHex)
	if err != nil {
		http.Error(w, "Неверный ID", http.StatusBadRequest)
		return
	}

	// Проверка владельца
	_, err = transactionsCol.DeleteOne(context.Background(), bson.M{"_id": objID, "user_id": userID})
	if err != nil {
		http.Error(w, "Не удалось удалить", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

// @Summary Получить все свои транзакции
// @Description Возвращает список всех транзакций текущего пользователя с фильтрами и пагинацией
// @Tags transactions
// @Produce json
// @Param bank   query string false "Фильтр по банку (kaspi, halyk, cash и т.д.)"
// @Param type   query string false "Фильтр по типу (Expense, Replenishment и т.д.)"
// @Param from   query string false "Дата от (формат YYYY-MM-DD)"
// @Param to     query string false "Дата до (формат YYYY-MM-DD)"
// @Param page   query int    false "Страница (от 1)" default(1)
// @Param limit  query int    false "Лимит (1–200)" default(50)
// @Security CookieAuth
// @Success 200 {object} map[string]interface{}
// @Failure 400,401,500 {object} map[string]string
// @Router /transactions [get]
func listTransactionsHandler(w http.ResponseWriter, r *http.Request) {
	userID, err := getCurrentUserID(r)
	if err != nil {
		http.Error(w, `{"error":"Не авторизован"}`, http.StatusUnauthorized)
		return
	}

	// Базовый запрос — только свои транзакции
	query := bson.M{"user_id": userID}

	// Фильтр по банку
	if bank := r.URL.Query().Get("bank"); bank != "" {
		query["bank"] = bank
	}

	// Фильтр по типу
	if typ := r.URL.Query().Get("type"); typ != "" {
		query["type"] = typ
	}

	// Фильтр по датам
	if fromStr := r.URL.Query().Get("from"); fromStr != "" {
		if t, err := time.Parse("2006-01-02", fromStr); err == nil {
			if existing, ok := query["date"].(bson.M); ok {
				existing["$gte"] = t
			} else {
				query["date"] = bson.M{"$gte": t}
			}
		}
	}

	if toStr := r.URL.Query().Get("to"); toStr != "" {
		if t, err := time.Parse("2006-01-02", toStr); err == nil {
			endOfDay := t.Add(24*time.Hour - time.Second)
			if existing, ok := query["date"].(bson.M); ok {
				existing["$lte"] = endOfDay
			} else {
				query["date"] = bson.M{"$lte": endOfDay}
			}
		}
	}

	// Пагинация
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit < 1 || limit > 200 {
		limit = 50
	}
	skip := int64((page - 1) * limit)

	ctx := context.Background()

	// Общее количество (для пагинации)
	total, err := transactionsCol.CountDocuments(ctx, query)
	if err != nil {
		http.Error(w, `{"error":"Ошибка сервера"}`, http.StatusInternalServerError)
		return
	}

	// Сам запрос
	cursor, err := transactionsCol.Find(ctx, query,
		options.Find().
			SetSort(bson.D{{"date", -1}}).
			SetLimit(int64(limit)).
			SetSkip(skip),
	)
	if err != nil {
		http.Error(w, `{"error":"Ошибка запроса"}`, http.StatusInternalServerError)
		return
	}
	defer cursor.Close(ctx)

	var transactions []Transaction
	if err := cursor.All(ctx, &transactions); err != nil {
		http.Error(w, `{"error":"Ошибка чтения данных"}`, http.StatusInternalServerError)
		return
	}

	// Формируем ответ
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":      true,
		"page":         page,
		"limit":        limit,
		"total":        total,
		"pages":        (total + int64(limit) - 1) / int64(limit),
		"transactions": formatTransactions(transactions), // у тебя уже есть эта функция
	})
}

func determineHalykType(amount float64, description string) string {
	descLower := strings.ToLower(description)

	if amount > 0 {
		return "Replenishment"
	}
	if strings.Contains(descLower, "перевод") || strings.Contains(descLower, "transfer") || strings.Contains(descLower, "p2p") {
		return "Transfers"
	}
	if strings.Contains(descLower, "оплата") || strings.Contains(descLower, "payment") || strings.Contains(descLower, "qr") {
		return "Payment"
	}
	return "Expense"
}
