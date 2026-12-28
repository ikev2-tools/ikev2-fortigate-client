using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace FortiVpnClient.App.Themes;

// Chute de neige décorative de Noël, posée sur un Canvas en surimpression.
// Active en décembre seulement (disparaît toute seule le 1er janvier). Non cliquable,
// légère (~24 à 80 flocons selon la taille, 25 images/s) et arrêtée quand la fenêtre est cachée.
public sealed class SnowFall
{
    public static bool InSeason => DateTime.Now.Month == 12;

    private sealed class Flake
    {
        public Ellipse Shape = null!;
        public double X, Y, Speed, Drift, Phase, Size;
    }

    private readonly Canvas _canvas;
    private readonly List<Flake> _flakes = new();
    private readonly DispatcherTimer _timer;
    private readonly Random _rng = new();
    private DateTime _last;

    public SnowFall(Canvas canvas)
    {
        _canvas = canvas;
        _timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(40) };
        _timer.Tick += Tick;
        _canvas.SizeChanged += (_, _) => Seed();
        _canvas.Loaded += (_, _) => { Seed(); Start(); };
        _canvas.Unloaded += (_, _) => Stop();
        // Fenêtre réduite ou cachée : on met l'animation en pause pour ne rien consommer.
        _canvas.IsVisibleChanged += (_, _) => { if (_canvas.IsVisible) Start(); else Stop(); };
    }

    public void Start()
    {
        if (_timer.IsEnabled) return;
        _last = DateTime.Now;
        _timer.Start();
    }

    public void Stop() => _timer.Stop();

    private void Seed()
    {
        double w = _canvas.ActualWidth, h = _canvas.ActualHeight;
        if (w < 1 || h < 1) return;

        int target = Math.Clamp((int)(w * h / 14000), 24, 80);
        while (_flakes.Count < target)
        {
            var f = NewFlake(w, h);
            _flakes.Add(f);
            _canvas.Children.Add(f.Shape);
        }
        while (_flakes.Count > target)
        {
            var f = _flakes[^1];
            _flakes.RemoveAt(_flakes.Count - 1);
            _canvas.Children.Remove(f.Shape);
        }
    }

    private Flake NewFlake(double w, double h)
    {
        double size = 2 + _rng.NextDouble() * 4;
        var shape = new Ellipse
        {
            Width = size,
            Height = size,
            Fill = Brushes.White,
            Opacity = 0.35 + _rng.NextDouble() * 0.5,
            IsHitTestVisible = false
        };
        var f = new Flake
        {
            Shape = shape,
            Size = size,
            X = _rng.NextDouble() * w,
            Y = _rng.NextDouble() * h,
            Speed = 18 + _rng.NextDouble() * 34,   // px/s
            Drift = 6 + _rng.NextDouble() * 14,
            Phase = _rng.NextDouble() * Math.PI * 2
        };
        Canvas.SetLeft(shape, f.X);
        Canvas.SetTop(shape, f.Y);
        return f;
    }

    private void Tick(object? sender, EventArgs e)
    {
        var now = DateTime.Now;
        double dt = (now - _last).TotalSeconds;
        _last = now;
        if (dt <= 0 || dt > 0.5) dt = 0.04;

        double w = _canvas.ActualWidth, h = _canvas.ActualHeight;
        if (w < 1 || h < 1) return;

        foreach (var f in _flakes)
        {
            f.Y += f.Speed * dt;
            f.Phase += dt;
            f.X += Math.Sin(f.Phase) * f.Drift * dt;

            if (f.Y > h + f.Size)
            {
                f.Y = -f.Size;
                f.X = _rng.NextDouble() * w;
            }
            if (f.X < -f.Size) f.X = w + f.Size;
            else if (f.X > w + f.Size) f.X = -f.Size;

            Canvas.SetLeft(f.Shape, f.X);
            Canvas.SetTop(f.Shape, f.Y);
        }
    }
}
