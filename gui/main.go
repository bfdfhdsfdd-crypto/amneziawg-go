package main

import (
	"embed"
	"log"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

//go:embed all:frontend/dist
var assets embed.FS

func init() {
	application.RegisterEvent[Status]("status")
	application.RegisterEvent[LogEntry]("log")
}

func main() {
	service := &AppService{}
	app := application.New(application.Options{
		Name:        "AmneziaWG Split",
		Description: "AmneziaWG GUI with process and country split tunneling",
		Services: []application.Service{
			application.NewService(service),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})
	service.app = app

	go func() {
		for {
			time.Sleep(time.Second)
			service.emitStatus()
		}
	}()

	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "AmneziaWG Split",
		Width:            1100,
		Height:           720,
		MinWidth:         860,
		MinHeight:        560,
		BackgroundColour: application.NewRGB(15, 18, 26),
		URL:              "/",
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
