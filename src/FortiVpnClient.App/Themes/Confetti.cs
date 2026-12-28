using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.App.Themes;

// Confettis du carnaval, posés sur un Canvas en surimpression (même esprit que SnowFall).
// Petits rectangles colorés qui tombent en se balançant doucement et en tournant sur eux-mêmes.
// Non cliquables, légers, mis en pause quand le Canvas est caché. Contrairement à la neige, l'animation
// ne démarre PAS toute seule : Start() / Stop() la pilotent (le mode carnaval peut être activé ou coupé).
public sealed class Confetti
{
    private sealed class Piece
    {
        public Rectangle Shape = null!;
        public RotateTransform Rotation = null!;
        public double X, Y, Speed, Drift, Phase, Size, Spin, Angle;
    }

    private readonly Canvas _canvas;
    private readonly List<Piece> _pieces = new();
    private readonly DispatcherTimer _timer;
    private readonly Random _rng = new();
    private DateTime _last;
    private bool _running;

    public Confetti(Canvas canvas)
    {
        _canvas = canvas;
        _canvas.Visibility = Visibility.Collapsed;
        _timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(40) };
        _timer.Tick += Tick;
        _canvas.SizeChanged += (_, _) => { if (_running) Seed(); };
        _canvas.Loaded += (_, _) => { if (_running) { Seed(); StartTimer(); } };
        _canvas.Unloaded += (_, _) => _timer.Stop();
        // Fenêtre réduite ou cachée : on met l'animation en pause pour ne rien consommer.
        _canvas.IsVisibleChanged += (_, _) => { if (_running && _canvas.IsVisible) StartTimer(); else _timer.Stop(); };
    }

    // Active les confettis : sème les pièces, lance l'animation et rend le Canvas visible.
    public void Start()
    {
        if (_running) return;
        _running = true;
        _canvas.Visibility = Visibility.Visible;
        Seed();
        StartTimer();
    }

    // Coupe les confettis : arrête l'animation, retire les pièces et cache le Canvas.
    public void Stop()
    {
        if (!_running) return;
        _running = false;
        _timer.Stop();
        _canvas.Children.Clear();
        _pieces.Clear();
        _canvas.Visibility = Visibility.Collapsed;
    }

    private void StartTimer()
    {
        if (_timer.IsEnabled) return;
        _last = DateTime.Now;
        _timer.Start();
    }

    private void Seed()
    {
        double w = _canvas.ActualWidth, h = _canvas.ActualHeight;
        if (w < 1 || h < 1) return;

        int target = Math.Clamp((int)(w * h / 15000), 24, 72);
        while (_pieces.Count < target)
        {
            var p = NewPiece(w, h);
            _pieces.Add(p);
            _canvas.Children.Add(p.Shape);
        }
        while (_pieces.Count > target)
        {
            var p = _pieces[^1];
            _pieces.RemoveAt(_pieces.Count - 1);
            _canvas.Children.Remove(p.Shape);
        }
    }

    private Piece NewPiece(double w, double h)
    {
        double size = 4 + _rng.NextDouble() * 5;
        var colors = CarnivalColors.Confetti;
        var color = (Color)ColorConverter.ConvertFromString(colors[_rng.Next(colors.Length)]);
        var rotation = new RotateTransform(_rng.NextDouble() * 360);
        var shape = new Rectangle
        {
            Width = size,
            Height = size * (0.5 + _rng.NextDouble() * 0.6),
            Fill = new SolidColorBrush(color),
            Opacity = 0.7 + _rng.NextDouble() * 0.3,
            IsHitTestVisible = false,
            RenderTransformOrigin = new Point(0.5, 0.5),
            RenderTransform = rotation
        };
        var p = new Piece
        {
            Shape = shape,
            Rotation = rotation,
            Size = size,
            X = _rng.NextDouble() * w,
            Y = _rng.NextDouble() * h,
            Speed = 24 + _rng.NextDouble() * 40,   // px/s
            Drift = 10 + _rng.NextDouble() * 20,
            Phase = _rng.NextDouble() * Math.PI * 2,
            Spin = (_rng.NextDouble() * 160 - 80),  // deg/s, dans un sens ou l'autre
            Angle = rotation.Angle
        };
        Canvas.SetLeft(shape, p.X);
        Canvas.SetTop(shape, p.Y);
        return p;
    }

    private void Tick(object? sender, EventArgs e)
    {
        var now = DateTime.Now;
        double dt = (now - _last).TotalSeconds;
        _last = now;
        if (dt <= 0 || dt > 0.5) dt = 0.04;

        double w = _canvas.ActualWidth, h = _canvas.ActualHeight;
        if (w < 1 || h < 1) return;

        foreach (var p in _pieces)
        {
            p.Y += p.Speed * dt;
            p.Phase += dt;
            p.X += Math.Sin(p.Phase) * p.Drift * dt;
            p.Angle += p.Spin * dt;
            p.Rotation.Angle = p.Angle;

            if (p.Y > h + p.Size)
            {
                p.Y = -p.Size;
                p.X = _rng.NextDouble() * w;
            }
            if (p.X < -p.Size) p.X = w + p.Size;
            else if (p.X > w + p.Size) p.X = -p.Size;

            Canvas.SetLeft(p.Shape, p.X);
            Canvas.SetTop(p.Shape, p.Y);
        }
    }
}
