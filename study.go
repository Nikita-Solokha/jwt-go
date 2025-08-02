package main

import (
	"encoding/json"
	"fmt"
	"github.com/golang-jwt/jwt"
	"log"
	"net/http"
	"time"
)

var sampleSecretKey = []byte("moiSecretCode")

func main() {
	// Маршрут для генерации токена
	http.HandleFunc("/generate-token", func(writer http.ResponseWriter, request *http.Request) {
		token, err := generateJWT()
		if err != nil {
			http.Error(writer, "Failed to generate token", http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		json.NewEncoder(writer).Encode(map[string]string{"token": token})
	})

	// Защищенный маршрут
	http.HandleFunc("/home", verifyJWT(handlePage))

	// Запуск сервера
	err := http.ListenAndServe(":8080", nil)
	if err != nil {
		log.Println("произошла ошибка при прослушивании на порту :8080", err)
	}
}

type Message struct {
	Status string `json:"status"`
	Info   string `json:"info"`
}

func handlePage(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "application/json")
	var message Message

	err := json.NewDecoder(request.Body).Decode(&message)
	if err != nil {
		http.Error(writer, "Invalid JSON", http.StatusBadRequest)
		return
	}

	err = json.NewEncoder(writer).Encode(message)
	if err != nil {
		http.Error(writer, "Failed to encode response", http.StatusInternalServerError)
		return
	}
}

func generateJWT() (string, error) {
	token := jwt.New(jwt.SigningMethodHS256)

	claims := token.Claims.(jwt.MapClaims)
	claims["exp"] = time.Now().Add(10 * time.Minute).Unix()
	claims["authorized"] = true
	claims["user"] = "username"

	tokenString, err := token.SignedString(sampleSecretKey)
	if err != nil {
		return "", err
	}

	return tokenString, nil
}

func verifyJWT(endpointHandler func(writer http.ResponseWriter, request *http.Request)) http.HandlerFunc {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if tokenString := request.Header.Get("Token"); tokenString != "" {
			token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
				if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
					writer.WriteHeader(http.StatusUnauthorized)
					writer.Write([]byte("Invalid token signing method"))
					return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
				}
				return sampleSecretKey, nil
			})

			if err != nil || !token.Valid {
				writer.WriteHeader(http.StatusUnauthorized)
				writer.Write([]byte("Invalid token"))
				return
			}
		} else {
			writer.WriteHeader(http.StatusUnauthorized)
			writer.Write([]byte("Missing token"))
			return
		}

		// Если токен валиден, вызываем обработчик
		endpointHandler(writer, request)
	})
}
