package cmd

import (
	"context"
	"log"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func openJarvisBuddyReader(ctx context.Context, dsn string, app store.Store) *store.JarvisQueryReader {
	pg, ok := app.(*store.PGStore)
	if !ok {
		log.Print("Jarvis 快查需要 PostgreSQL 应用连接")
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	reader, err := store.OpenJarvisQueryReader(ctx, dsn)
	if err != nil {
		log.Print("Jarvis 快查只读连接不可用")
		return nil
	}
	if err := reader.ValidateDatabase(ctx, pg); err != nil {
		reader.Close()
		log.Print("Jarvis 快查只读连接未通过应用数据库同源校验")
		return nil
	}
	return reader
}
